<?php
declare(strict_types=1);

namespace MSS\Security\Model\License;

interface StoreInterface
{
    public function key(): string;
    public function installationId(): string;
    public function load(): array;
    public function save(array $state): void;
}
