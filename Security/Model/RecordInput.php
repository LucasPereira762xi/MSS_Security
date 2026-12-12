<?php
declare(strict_types=1);

namespace MSS\Security\Model;

class RecordInput
{
    private const SEVERITIES = ['info', 'warning', 'critical'];

    public function event(string $source, string $type, string $description, string $severity): array
    {
        return ['source' => $this->plain($source, 100), 'type' => $this->plain($type, 100),
            'description' => $this->plain($description, 2000), 'severity' => $this->severity($severity)];
    }

    public function notification(string $source, string $title, string $message, string $severity): array
    {
        return ['source' => $this->plain($source, 100), 'title' => $this->plain($title, 255),
            'message' => $this->plain($message, 2000), 'severity' => $this->severity($severity)];
    }

    public function filters(array $query): array
    {
        $page = filter_var($query['page'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 1000000]]);
        $source = $query['source'] ?? '';
        $severity = $query['severity'] ?? '';
        return ['page' => $page ?: 1,
            'source' => is_string($source) && preg_match('/^[A-Za-z0-9_. -]{1,100}$/D', $source) ? $source : '',
            'severity' => is_string($severity) && in_array($severity, self::SEVERITIES, true) ? $severity : '',
            'from' => $this->date($query['from'] ?? ''), 'to' => $this->date($query['to'] ?? '')];
    }

    private function plain(string $value, int $max): string
    {
        $value = trim($value);
        if ($value === '' || strlen($value) > $max || strpbrk($value, '<>') !== false || preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F]/', $value)) {
            throw new \InvalidArgumentException('Invalid MSS record field');
        }
        return $value;
    }

    private function severity(string $severity): string
    {
        if (!in_array($severity, self::SEVERITIES, true)) {
            throw new \InvalidArgumentException('Invalid MSS severity');
        }
        return $severity;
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
