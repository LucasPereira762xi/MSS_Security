<?php
declare(strict_types=1);

namespace MSS\Security\Model\License;

final class ProofVerifier
{
    public function verify(string $proof, string $publicKey, string $installationId, string $issuer, string $audience): ?array
    {
        if ($publicKey === '' || $issuer === '' || $audience === '' || strlen($proof) > 16384) {
            return null;
        }
        $parts = explode('.', $proof);
        if (count($parts) !== 3) {
            return null;
        }
        foreach ($parts as $part) {
            if ($part === '' || !preg_match('/^[A-Za-z0-9_-]+$/D', $part)) {
                return null;
            }
        }
        $decode = static function (string $part): string|false {
            return base64_decode(strtr($part, '-_', '+/'), true);
        };
        try {
            $header = json_decode($decode($parts[0]), true, 8, JSON_THROW_ON_ERROR);
            $claims = json_decode($decode($parts[1]), true, 8, JSON_THROW_ON_ERROR);
        } catch (\Throwable $error) {
            return null;
        }
        if (!is_array($header) || $header !== ['alg' => 'RS256', 'typ' => 'JWT'] || !is_array($claims)) {
            return null;
        }
        $signature = $decode($parts[2]);
        if ($signature === false || openssl_verify($parts[0] . '.' . $parts[1], $signature, $publicKey, OPENSSL_ALGO_SHA256) !== 1) {
            return null;
        }
        if (($claims['iss'] ?? null) !== $issuer || ($claims['aud'] ?? null) !== $audience
            || ($claims['installation_id'] ?? null) !== $installationId
            || !is_int($claims['exp'] ?? null) || $claims['exp'] <= time()
            || (isset($claims['nbf']) && (!is_int($claims['nbf']) || $claims['nbf'] > time()))) {
            return null;
        }
        return $claims;
    }
}
