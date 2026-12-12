<?php
declare(strict_types=1);

namespace MSS\Security\Api;

interface RecordPublisherInterface
{
    public function publishEvent(string $source, string $type, string $description, string $severity, array $context = []): ?int;

    public function publishNotification(string $source, string $title, string $message, string $severity, array $context = []): ?int;
}
