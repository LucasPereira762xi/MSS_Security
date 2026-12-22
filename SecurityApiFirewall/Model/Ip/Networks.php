<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\Ip;

final class Networks
{
    /** @return string[] */
    public static function parse(string $input): array
    {
        $tokens = preg_split('/[\s,]+/', trim($input), -1, PREG_SPLIT_NO_EMPTY);
        if (!$tokens || count($tokens) > 64 || strlen($input) > 4096) {
            throw new \InvalidArgumentException('Enter 1 to 64 IP networks');
        }
        $result = [];
        foreach ($tokens as $token) {
            $parts = explode('/', $token);
            if (count($parts) > 2 || $parts[0] === '' || filter_var($parts[0], FILTER_VALIDATE_IP) === false) {
                throw new \InvalidArgumentException('Invalid IP network');
            }
            $binary = inet_pton($parts[0]);
            $width = strlen($binary) * 8;
            $prefix = $width;
            if (isset($parts[1])) {
                if (!preg_match('/^(0|[1-9][0-9]*)$/D', $parts[1]) || (int) $parts[1] > $width) {
                    throw new \InvalidArgumentException('Invalid CIDR prefix');
                }
                $prefix = (int) $parts[1];
            }
            $masked = self::mask($binary, $prefix);
            $canonical = inet_ntop($masked) . (isset($parts[1]) ? '/' . $prefix : '');
            $result[$canonical] = $canonical;
        }
        return array_values($result);
    }

    /** @param string[] $networks */
    public static function contains(array $networks, string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }
        $address = inet_pton($ip);
        foreach ($networks as $network) {
            $parts = explode('/', $network, 2);
            $base = inet_pton($parts[0]);
            if ($base === false || strlen($base) !== strlen($address)) {
                continue;
            }
            $prefix = isset($parts[1]) ? (int) $parts[1] : strlen($base) * 8;
            if (self::mask($address, $prefix) === self::mask($base, $prefix)) {
                return true;
            }
        }
        return false;
    }

    private static function mask(string $binary, int $prefix): string
    {
        $result = '';
        for ($i = 0, $length = strlen($binary); $i < $length; ++$i) {
            $bits = max(0, min(8, $prefix - $i * 8));
            $result .= chr(ord($binary[$i]) & (0xff << (8 - $bits) & 0xff));
        }
        return $result;
    }
}
