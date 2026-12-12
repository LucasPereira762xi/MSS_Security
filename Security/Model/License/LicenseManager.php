<?php
declare(strict_types=1);

namespace MSS\Security\Model\License;

use Magento\Framework\Lock\LockManagerInterface;
use MSS\Security\Api\LicenseStatusInterface;
use MSS\Security\Api\VersionStatusInterface;
use MSS\Security\Model\Version;

final class LicenseManager implements LicenseStatusInterface, VersionStatusInterface
{
    private StoreInterface $store;
    private RemoteClientInterface $client;
    private ProofVerifier $verifier;
    private LockManagerInterface $lock;
    private string $publicKey;
    private string $issuer;
    private string $audience;

    public function __construct(
        StoreInterface $store,
        RemoteClientInterface $client,
        ProofVerifier $verifier,
        LockManagerInterface $lock,
        string $publicKey = '',
        string $issuer = '',
        string $audience = ''
    ) {
        $this->store = $store;
        $this->client = $client;
        $this->verifier = $verifier;
        $this->lock = $lock;
        $this->publicKey = $publicKey;
        $this->issuer = $issuer;
        $this->audience = $audience;
    }

    public function refresh(): array
    {
        $key = $this->store->key();
        if ($key === '') {
            return ['status' => 'not_configured', 'is_valid' => 0];
        }
        if (!$this->lock->lock('mss_security_license_validation', 0)) {
            return $this->status();
        }
        try {
            $state = $this->store->load();
            $fingerprint = hash('sha256', $key);
            if (!hash_equals((string) ($state['key_fingerprint'] ?? ''), $fingerprint)) {
                $state = [];
            }
            $state['key_fingerprint'] = $fingerprint;
            $state['last_checked'] = time();
            try {
                $response = $this->client->validate($key, $this->store->installationId(), Version::NUMBER);
            } catch (\Throwable $error) {
                $state['last_error'] = 'unreachable';
                $this->store->save($state);
                return $this->statusFrom($state);
            }
            if (($response['status'] ?? null) === 'valid' && is_string($response['proof'] ?? null)) {
                $claims = $this->verifier->verify($response['proof'], $this->publicKey, $this->store->installationId(), $this->issuer, $this->audience);
                if ($claims !== null) {
                    $state['proof'] = $response['proof'];
                    $state['confirmed'] = 'valid';
                    $state['last_validated'] = time();
                    unset($state['last_error']);
                } else {
                    $state['last_error'] = 'invalid_response';
                }
            } elseif (in_array($response['status'] ?? null, ['invalid', 'revoked', 'expired'], true)) {
                $state['confirmed'] = $response['status'];
                unset($state['proof'], $state['last_error']);
            } else {
                $state['last_error'] = 'invalid_response';
            }
            $this->store->save($state);
            return $this->statusFrom($state);
        } finally {
            $this->lock->unlock('mss_security_license_validation');
        }
    }

    public function status(): array
    {
        if ($this->store->key() === '') {
            return ['status' => 'not_configured', 'is_valid' => 0];
        }
        return $this->statusFrom($this->store->load());
    }

    private function statusFrom(array $state): array
    {
        $result = ['status' => 'verification_required', 'is_valid' => 0];
        if (!$this->matchesKey($state)) {
            return $result;
        }
        foreach (['last_checked', 'last_validated'] as $field) {
            if (isset($state[$field]) && is_int($state[$field])) {
                $result[$field] = $state[$field];
            }
        }
        if (in_array($state['confirmed'] ?? null, ['invalid', 'revoked', 'expired'], true)) {
            $result['status'] = $state['confirmed'];
        } else {
            $claims = $this->validClaims($state);
            if ($claims !== null) {
                $result['status'] = (isset($claims['license_expires_at']) && is_int($claims['license_expires_at']) && $claims['license_expires_at'] <= time()) ? 'expired' : 'valid';
                if (isset($claims['license_expires_at']) && is_int($claims['license_expires_at'])) {
                    $result['valid_until'] = $claims['license_expires_at'];
                }
            }
        }
        if (isset($state['last_error'])) {
            if (in_array($result['status'], ['valid', 'invalid', 'revoked', 'expired'], true)) {
                $result['last_confirmed_status'] = $result['status'];
            }
            $result['status'] = $state['last_error'] === 'unreachable' ? 'unreachable' : 'verification_required';
            $result['error'] = $state['last_error'] === 'unreachable' ? 'unreachable' : 'invalid_response';
        }
        $result['is_valid'] = $result['status'] === 'valid' ? 1 : 0;
        return $result;
    }

    private function validClaims(array $state): ?array
    {
        if (!$this->matchesKey($state) || !is_string($state['proof'] ?? null)) {
            return null;
        }
        return $this->verifier->verify($state['proof'], $this->publicKey, $this->store->installationId(), $this->issuer, $this->audience);
    }

    private function matchesKey(array $state): bool
    {
        $key = $this->store->key();
        return $key !== '' && is_string($state['key_fingerprint'] ?? null)
            && hash_equals($state['key_fingerprint'], hash('sha256', $key));
    }

    public function versionStatus(): array
    {
        $claims = $this->validClaims($this->store->load());
        if ($claims === null || !is_string($claims['latest_version'] ?? null)
            || !preg_match('/^\d+\.\d+\.\d+$/D', $claims['latest_version'])) {
            return ['status' => 'unknown'];
        }
        if (version_compare($claims['latest_version'], Version::NUMBER, '<=')) {
            return ['status' => 'current', 'latest_version' => $claims['latest_version']];
        }
        $entitled = is_int($claims['updates_until'] ?? null) && $claims['updates_until'] >= time();
        return ['status' => $entitled ? 'update_available' : 'update_without_entitlement', 'latest_version' => $claims['latest_version']];
    }
}
