<?php
declare(strict_types=1);

namespace MSS\Security\Test\Unit;

use MSS\Security\Model\RecordInput;
use PHPUnit\Framework\TestCase;

class RecordInputTest extends TestCase
{
    public function testLegacyFourArgumentsRemainValid(): void
    {
        $input = new RecordInput();
        self::assertSame('warning', $input->event('Legacy Source', 'login', 'Blocked', 'warning')['severity']);
        self::assertSame('Title', $input->notification('Legacy Source', 'Title', 'Message', 'info')['title']);
    }

    public function testEventContextIsNormalized(): void
    {
        $row = (new RecordInput())->event('MSS_XssProtection', 'xss.detected', 'Blocked', 'critical', [
            'ip_address' => '203.0.113.42', 'actor_type' => 'guest', 'store_id' => 0,
            'request_method' => 'post', 'target_type' => 'customer', 'target_id' => '42',
            'metadata' => ['rule' => ['id' => 'XSS_001']],
        ]);
        self::assertSame('POST', $row['request_method']);
        self::assertSame(0, $row['store_id']);
        self::assertSame('42', $row['target_id']);
        self::assertSame('{"rule":{"id":"XSS_001"}}', $row['metadata']);
        self::assertNull($row['actor_id']);
    }

    public function testNotificationDefaults(): void
    {
        $row = (new RecordInput())->notification('MSS_XssProtection', 'Title', 'Message', 'info');
        self::assertNull($row['event_id']);
        self::assertSame(0, $row['action_required']);
        self::assertSame('{}', $row['action_params']);
        self::assertNull($row['deduplication_key']);
    }

    /** @dataProvider invalidEvents */
    public function testInvalidEventContextIsRejected(array $context): void
    {
        $this->expectException(\InvalidArgumentException::class);
        (new RecordInput())->event('MSS_XssProtection', 'xss.detected', 'Blocked', 'warning', $context);
    }

    public static function invalidEvents(): array
    {
        return [
            'unknown' => [['unexpected' => 1]],
            'ip' => [['ip_address' => '999.999.999.999']],
            'date' => [['occurred_at' => '2026-02-30 12:00:00']],
            'json value' => [['metadata' => ['count' => INF]]],
            'numeric top-level metadata key' => [['metadata' => [2 => 'value']]],
            'secret nested' => [['metadata' => ['nested' => ['apiToken' => 'secret']]]],
            'CVV variant' => [['metadata' => ['payment' => ['cvv2' => '123']]]],
            'PAN variant' => [['metadata' => ['payment' => ['pan_number' => '4111111111111111']]]],
            'html' => [['target_id' => '<script>']],
            'path query' => [['request_path' => '/rest/V1/cart?token=secret']],
        ];
    }

    /** @dataProvider invalidNotifications */
    public function testUnsafeNotificationContextIsRejected(array $context): void
    {
        $this->expectException(\InvalidArgumentException::class);
        (new RecordInput())->notification('MSS_XssProtection', 'Title', 'Message', 'warning', $context);
    }

    public static function invalidNotifications(): array
    {
        return [
            'route without ACL' => [['action_label' => 'Open', 'action_route' => 'mss_security/events/index']],
            'external route' => [['action_label' => 'Open', 'action_route' => 'https://evil.test/x', 'action_resource' => 'MSS_Security::events']],
            'route traversal' => [['action_label' => 'Open', 'action_route' => 'mss_security/../index', 'action_resource' => 'MSS_Security::events']],
            'secret parameter' => [['action_label' => 'Open', 'action_route' => 'mss_security/events/index', 'action_resource' => 'MSS_Security::events', 'action_params' => ['form_key' => 'secret']]],
            'URL builder query parameter' => [['action_label' => 'Open', 'action_route' => 'mss_security/events/index', 'action_resource' => 'MSS_Security::events', 'action_params' => ['_query' => 'redirect=https://evil.test']]],
            'external URL parameter' => [['action_label' => 'Open', 'action_route' => 'mss_security/events/index', 'action_resource' => 'MSS_Security::events', 'action_params' => ['destination' => 'https://evil.test']]],
            'past expiry' => [['expires_at' => '2000-01-01 00:00:00']],
            'bad event id' => [['event_id' => -1]],
        ];
    }
}
