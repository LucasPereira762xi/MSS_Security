<?php

declare(strict_types=1);

namespace MSS\Security\Test\Unit;

use Magento\Framework\Lock\LockManagerInterface;
use MSS\Security\Model\License\LicenseManager;
use MSS\Security\Model\License\ProofVerifier;
use MSS\Security\Model\License\RemoteClientInterface;
use MSS\Security\Model\License\StoreInterface;
use PHPUnit\Framework\TestCase;

class LicensePhase3Test extends TestCase
{
    private function keys(): array
    {
        $private = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($private, $pem);
        return [$pem, openssl_pkey_get_details($private)['key']];
    }

    private function proof(string $private, array $claims): string
    {
        $encode = static fn (array $data): string => rtrim(strtr(base64_encode(json_encode($data, JSON_THROW_ON_ERROR)), '+/', '-_'), '=');
        $body = $encode(['alg' => 'RS256', 'typ' => 'JWT']) . '.' . $encode($claims);
        openssl_sign($body, $signature, $private, OPENSSL_ALGO_SHA256);
        return $body . '.' . rtrim(strtr(base64_encode($signature), '+/', '-_'), '=');
    }

    private function claims(): array
    {
        return ['iss' => 'mss-test', 'aud' => 'mss-security', 'installation_id' => 'installation-1',
            'exp' => time() + 3600, 'license_expires_at' => time() + 7200,
            'updates_until' => time() + 7200, 'latest_version' => '0.2.0'];
    }

    public function testProofRejectsTamperingWrongInstallationAndExpiration(): void
    {
        [$private, $public] = $this->keys();
        $verifier = new ProofVerifier();
        $valid = $this->proof($private, $this->claims());
        self::assertSame('installation-1', $verifier->verify($valid, $public, 'installation-1', 'mss-test', 'mss-security')['installation_id']);
        $parts = explode('.', $valid);
        $parts[1] = rtrim(strtr(base64_encode(json_encode(array_replace($this->claims(), ['installation_id' => 'installation-2']))), '+/', '-_'), '=');
        self::assertNull($verifier->verify(implode('.', $parts), $public, 'installation-1', 'mss-test', 'mss-security'));
        self::assertNull($verifier->verify($valid, $public, 'installation-2', 'mss-test', 'mss-security'));
        self::assertNull($verifier->verify($this->proof($private, array_replace($this->claims(), ['exp' => time() - 1])), $public, 'installation-1', 'mss-test', 'mss-security'));
    }

    public function testManagerCoversMissingKeyValidProofOutageRevocationAndVersion(): void
    {
        [$private, $public] = $this->keys();
        $store = new Phase3MemoryStore();
        $client = new Phase3FakeClient();
        $lock = $this->createMock(LockManagerInterface::class);
        $lock->method('lock')->willReturn(true);
        $lock->method('unlock')->willReturn(true);
        $manager = new LicenseManager($store, $client, new ProofVerifier(), $lock, $public, 'mss-test', 'mss-security');

        self::assertSame('not_configured', $manager->refresh()['status']);
        self::assertSame(0, $manager->status()['is_valid']);
        self::assertSame(0, $client->calls);
        $store->key = 'private-test-key';
        $client->result = ['status' => 'valid', 'proof' => $this->proof($private, $this->claims())];
        self::assertSame('valid', $manager->refresh()['status']);
        self::assertSame(1, $manager->status()['is_valid']);
        $callsAfterRefresh = $client->calls;
        self::assertSame('update_available', $manager->versionStatus()['status']);
        self::assertArrayNotHasKey('proof', $manager->status());
        self::assertSame($callsAfterRefresh, $client->calls, 'Status reads must never call the remote client.');
        $store->key = 'another-private-key';
        self::assertSame('verification_required', $manager->status()['status']);
        self::assertSame('unknown', $manager->versionStatus()['status']);
        $store->key = '';
        self::assertSame('unknown', $manager->versionStatus()['status']);
        $store->key = 'private-test-key';
        $client->exception = new \RuntimeException('private-test-key leaked by transport');
        self::assertSame('unreachable', $manager->refresh()['status']);
        self::assertSame('valid', $manager->status()['last_confirmed_status']);
        self::assertStringNotContainsString('private-test-key', json_encode($manager->status()));
        $client->exception = null;
        $client->result = ['status' => 'revoked'];
        self::assertSame('revoked', $manager->refresh()['status']);
        self::assertSame(0, $manager->status()['is_valid']);
        self::assertSame('unknown', $manager->versionStatus()['status']);
        $client->exception = new \RuntimeException('timeout');
        self::assertSame('revoked', $manager->refresh()['last_confirmed_status']);
    }

    public function testManagerRejectsInvalidProofAndSkipsConcurrentChecks(): void
    {
        [$private, $public] = $this->keys();
        $store = new Phase3MemoryStore();
        $store->key = 'secret';
        $client = new Phase3FakeClient();
        $lock = $this->createMock(LockManagerInterface::class);
        $lock->method('lock')->willReturn(false);
        $manager = new LicenseManager($store, $client, new ProofVerifier(), $lock, $public, 'mss-test', 'mss-security');
        self::assertSame('verification_required', $manager->refresh()['status']);
        self::assertSame(0, $client->calls);

        $lock = $this->createMock(LockManagerInterface::class);
        $lock->method('lock')->willReturn(true);
        $lock->method('unlock')->willReturn(true);
        $manager = new LicenseManager($store, $client, new ProofVerifier(), $lock, $public, 'mss-test', 'mss-security');
        $client->result = ['status' => 'valid', 'proof' => $this->proof($private, array_replace($this->claims(), ['installation_id' => 'another']))];
        self::assertSame('verification_required', $manager->refresh()['status']);
        $client->result = ['status' => 'valid', 'proof' => 'malformed'];
        self::assertSame('verification_required', $manager->refresh()['status']);
        $client->exception = new \RuntimeException('timeout');
        self::assertSame('unreachable', $manager->refresh()['status']);
    }
}

class Phase3MemoryStore implements StoreInterface
{
    public string $key = '';
    public array $state = [];
    public function key(): string { return $this->key; }
    public function installationId(): string { return 'installation-1'; }
    public function load(): array { return $this->state; }
    public function save(array $state): void { $this->state = $state; }
}

class Phase3FakeClient implements RemoteClientInterface
{
    public int $calls = 0;
    public array $result = [];
    public ?\Throwable $exception = null;
    public function validate(string $key, string $installationId, string $version): array
    {
        $this->calls++;
        if ($this->exception) { throw $this->exception; }
        return $this->result;
    }
}
