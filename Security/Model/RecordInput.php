<?php
declare(strict_types=1);

namespace MSS\Security\Model;

class RecordInput
{
    private const SEVERITIES = ['info', 'warning', 'critical'];
    private const EVENT_CONTEXT = ['ip_address', 'actor_type', 'actor_id', 'target_type', 'target_id', 'store_id', 'request_path', 'request_method', 'action', 'correlation_id', 'metadata', 'occurred_at'];
    private const NOTIFICATION_CONTEXT = ['code', 'event_id', 'action_required', 'action_label', 'action_route', 'action_params', 'action_resource', 'deduplication_key', 'store_id', 'expires_at', 'metadata'];

    public function event(string $source, string $type, string $description, string $severity, array $context = []): array
    {
        $this->checkKeys($context, self::EVENT_CONTEXT);
        $row = ['source' => $this->plain($source, 100), 'type' => $this->plain($type, 100),
            'description' => $this->plain($description, 2000), 'severity' => $this->severity($severity)];
        foreach (self::EVENT_CONTEXT as $key) {
            $value = $context[$key] ?? null;
            if ($value === null) {
                $row[$key] = null;
            } elseif ($key === 'ip_address') {
                $row[$key] = is_string($value) && strlen($value) <= 45 && filter_var($value, FILTER_VALIDATE_IP) ? $value : $this->invalid();
            } elseif ($key === 'actor_type') {
                $row[$key] = is_string($value) && in_array($value, ['admin', 'customer', 'guest', 'system', 'integration'], true) ? $value : $this->invalid();
            } elseif ($key === 'actor_id') {
                $row[$key] = $this->integer($value, 1);
            } elseif ($key === 'store_id') {
                $row[$key] = $this->integer($value, 0);
            } elseif ($key === 'request_path') {
                $row[$key] = is_string($value) && preg_match('~^/(?!/)(?!.*(?:[?#]|\.\.|\\\\|%2e|%2f)).*$~iD', $value) ? $this->plain($value, 1024) : $this->invalid();
            } elseif ($key === 'request_method') {
                $method = is_string($value) ? strtoupper($value) : '';
                $row[$key] = preg_match('/^[A-Z]{1,16}$/D', $method) ? $method : $this->invalid();
            } elseif ($key === 'metadata') {
                $row[$key] = $this->json($value, 16384, false);
            } elseif ($key === 'occurred_at') {
                $row[$key] = $this->utcDate($value);
            } else {
                $row[$key] = $this->plainTyped($value, ['target_id' => 128, 'correlation_id' => 128][$key] ?? 100);
            }
        }
        return $row;
    }

    public function notification(string $source, string $title, string $message, string $severity, array $context = []): array
    {
        $this->checkKeys($context, self::NOTIFICATION_CONTEXT);
        $row = ['source' => $this->plain($source, 100), 'title' => $this->plain($title, 255),
            'message' => $this->plain($message, 2000), 'severity' => $this->severity($severity)];
        foreach (self::NOTIFICATION_CONTEXT as $key) {
            $value = $context[$key] ?? null;
            if ($value === null) {
                $row[$key] = $key === 'action_required' ? 0 : ($key === 'action_params' ? '{}' : null);
            } elseif ($key === 'event_id') {
                $row[$key] = $this->integer($value, 1);
            } elseif ($key === 'store_id') {
                $row[$key] = $this->integer($value, 0);
            } elseif ($key === 'action_required') {
                $row[$key] = is_bool($value) ? (int) $value : $this->invalid();
            } elseif ($key === 'action_route') {
                $row[$key] = is_string($value) && preg_match('~^[A-Za-z0-9_]+/[A-Za-z0-9_]+/[A-Za-z0-9_]+$~D', $value) ? $this->plain($value, 255) : $this->invalid();
            } elseif ($key === 'action_resource') {
                $row[$key] = is_string($value) && preg_match('/^[A-Za-z][A-Za-z0-9_]*::[A-Za-z][A-Za-z0-9_]*$/D', $value) ? $this->plain($value, 255) : $this->invalid();
            } elseif ($key === 'action_params') {
                if (is_array($value)) {
                    foreach ($value as $param) {
                        if (is_string($param) && (str_contains($param, '://') || preg_match('/[?#\\\\]|\.\.|%2e|%2f/i', $param))) {
                            $this->invalid();
                        }
                    }
                }
                $row[$key] = $this->json($value, 2048, true);
            } elseif ($key === 'metadata') {
                $row[$key] = $this->json($value, 16384, false);
            } elseif ($key === 'expires_at') {
                $row[$key] = $this->utcDate($value);
                if ($row[$key] <= gmdate('Y-m-d H:i:s')) {
                    $this->invalid();
                }
            } else {
                $row[$key] = $this->plainTyped($value, ['action_label' => 100, 'deduplication_key' => 128, 'code' => 100][$key] ?? 100);
            }
        }
        $links = array_filter([$row['action_label'], $row['action_route'], $row['action_resource']], static fn ($value) => $value !== null);
        if (count($links) !== 0 && count($links) !== 3 || $row['action_route'] === null && $row['action_params'] !== '{}') {
            $this->invalid();
        }
        return $row;
    }

    public function filters(array $query): array
    {
        $page = filter_var($query['page'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 1000000]]);
        $source = $query['source'] ?? '';
        $severity = $query['severity'] ?? '';
        $type = $query['type'] ?? '';
        return ['page' => $page ?: 1,
            'source' => is_string($source) && preg_match('/^[A-Za-z0-9_. -]{1,100}$/D', $source) ? $source : '',
            'severity' => is_string($severity) && in_array($severity, self::SEVERITIES, true) ? $severity : '',
            'from' => $this->date($query['from'] ?? ''), 'to' => $this->date($query['to'] ?? ''),
            'type' => is_string($type) && preg_match('/^[A-Za-z0-9_.-]{1,100}$/D', $type) ? $type : ''];
    }

    private function checkKeys(array $context, array $allowed): void
    {
        foreach ($context as $key => $value) {
            if (!is_string($key) || !in_array($key, $allowed, true)) {
                $this->invalid();
            }
        }
    }

    private function plainTyped($value, int $max): string
    {
        return is_string($value) ? $this->plain($value, $max) : $this->invalid();
    }

    private function plain(string $value, int $max): string
    {
        $value = trim($value);
        if ($value === '' || strlen($value) > $max || !preg_match('//u', $value)
            || strpbrk($value, '<>') !== false || preg_match('/[\x00-\x1F\x7F]/', $value)) {
            $this->invalid();
        }
        return $value;
    }

    private function integer($value, int $minimum): int
    {
        return is_int($value) && $value >= $minimum ? $value : $this->invalid();
    }

    private function severity(string $severity): string
    {
        return in_array($severity, self::SEVERITIES, true) ? $severity : $this->invalid();
    }

    private function utcDate($value): string
    {
        if (!is_string($value) || !preg_match('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/D', $value)) {
            $this->invalid();
        }
        $date = \DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $value, new \DateTimeZone('UTC'));
        if (!$date || $date->format('Y-m-d H:i:s') !== $value) {
            $this->invalid();
        }
        return $value;
    }

    private function json($value, int $limit, bool $scalarsOnly): string
    {
        if (!is_array($value) || ($value !== [] && array_is_list($value))) {
            $this->invalid();
        }
        foreach (array_keys($value) as $key) {
            if (!is_string($key)) {
                $this->invalid();
            }
        }
        $this->checkJson($value, 1, $scalarsOnly);
        try {
            $json = json_encode($value === [] ? (object) [] : $this->sorted($value), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (\JsonException $exception) {
            $this->invalid();
        }
        if (strlen($json) > $limit) {
            $this->invalid();
        }
        return $json;
    }

    private function checkJson(array $values, int $depth, bool $scalarsOnly): void
    {
        if ($depth > 8) {
            $this->invalid();
        }
        foreach ($values as $key => $value) {
            if (is_string($key) && $this->sensitiveKey($key)) {
                $this->invalid();
            }
            if ($scalarsOnly && (!is_string($key) || !preg_match('/^[A-Za-z][A-Za-z0-9_]{0,63}$/D', $key))) {
                $this->invalid();
            }
            if (is_array($value)) {
                if ($scalarsOnly) {
                    $this->invalid();
                }
                $this->checkJson($value, $depth + 1, false);
            } elseif (is_string($value)) {
                if (!preg_match('//u', $value) || strpbrk($value, '<>') !== false || preg_match('/[\x00-\x1F\x7F]/', $value)) {
                    $this->invalid();
                }
            } elseif (!is_null($value) && !is_bool($value) && !is_int($value) && !(is_float($value) && is_finite($value))) {
                $this->invalid();
            }
        }
    }

    private function sensitiveKey(string $key): bool
    {
        $normalized = strtolower(preg_replace('/[^A-Za-z0-9]/', '', $key));
        if (in_array($normalized, ['pan', 'cvv', 'cvc', 'authorization', 'auth', 'formkey', 'apikey', 'accesskey', 'secretkey', 'cardnumber', 'redirect', 'redirecturl', 'uenc', 'url', 'back', 'return'], true)) {
            return true;
        }
        if (str_ends_with($normalized, 'pan') || str_starts_with($normalized, 'pannumber') || str_contains($normalized, 'primaryaccountnumber')) {
            return true;
        }
        foreach (['password', 'passwd', 'token', 'secret', 'cookie', 'authorization', 'apikey', 'formkey', 'cardnumber', 'redirect', 'cvv', 'cvc'] as $term) {
            if (str_contains($normalized, $term)) {
                return true;
            }
        }
        return false;
    }

    private function sorted(array $values): array
    {
        if (!array_is_list($values)) {
            ksort($values, SORT_STRING);
        }
        foreach ($values as &$value) {
            if (is_array($value)) {
                $value = $this->sorted($value);
            }
        }
        return $values;
    }

    private function invalid(): never
    {
        throw new \InvalidArgumentException('Invalid MSS record field');
    }

    private function date($value): string
    {
        if (!is_string($value) || !preg_match('/^\d{4}-\d{2}-\d{2}$/D', $value)) {
            return '';
        }
        $date = \DateTimeImmutable::createFromFormat('!Y-m-d', $value);
        return $date && $date->format('Y-m-d') === $value ? $value : '';
    }
}
