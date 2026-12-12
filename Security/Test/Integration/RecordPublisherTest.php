<?php
declare(strict_types=1);

namespace MSS\Security\Test\Integration;

use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\ResourceConnection;
use MSS\Security\Api\RecordPublisherInterface;
use PHPUnit\Framework\TestCase;

/** Uses connection-local temporary tables; it never modifies installed MSS tables. */
class RecordPublisherTest extends TestCase
{
    public function testPublishingAndDeduplicationOnRealMysqlAdapter(): void
    {
        $bootstrap = Bootstrap::create(BP, $_SERVER);
        $manager = $bootstrap->getObjectManager();
        $resource = $manager->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $events = $db->quoteIdentifier($resource->getTableName('mss_security_event'));
        $notifications = $db->quoteIdentifier($resource->getTableName('mss_security_notification'));
        $db->query("CREATE TEMPORARY TABLE $events (
            entity_id int unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY,
            source varchar(100) NOT NULL, type varchar(100) NOT NULL,
            description text NOT NULL, severity varchar(16) NOT NULL,
            ip_address varchar(45), actor_type varchar(16), actor_id int unsigned,
            target_type varchar(100), target_id varchar(128), store_id int unsigned,
            request_path varchar(1024), request_method varchar(16), action varchar(100),
            correlation_id varchar(128), metadata text, occurred_at datetime NULL,
            created_at timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB");
        $db->query("CREATE TEMPORARY TABLE $notifications (
            entity_id int unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY,
            source varchar(100) NOT NULL, title varchar(255) NOT NULL, message text NOT NULL,
            severity varchar(16) NOT NULL, is_read smallint unsigned NOT NULL DEFAULT 0,
            created_at timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
            code varchar(100), event_id int unsigned, action_required smallint unsigned NOT NULL DEFAULT 0,
            action_label varchar(100), action_route varchar(255), action_params text,
            action_resource varchar(255), deduplication_key varchar(128),
            active_hash varchar(64) UNIQUE, store_id int unsigned, expires_at datetime NULL,
            metadata text, updated_at datetime NULL, occurrences int unsigned NOT NULL DEFAULT 1
        ) ENGINE=InnoDB");
        try {
            $publisher = $manager->get(RecordPublisherInterface::class);
            $eventId = $publisher->publishEvent('MSS_Test', 'audit.created', 'A fact occurred', 'info');
            self::assertGreaterThan(0, $eventId);
            self::assertNotSame($eventId, $publisher->publishEvent('MSS_Test', 'audit.created', 'A fact occurred', 'info'));
            self::assertSame(0, (int) $db->fetchOne("SELECT COUNT(*) FROM $notifications"));
            $first = $publisher->publishNotification('MSS_Test', 'Alert', 'A message', 'warning',
                ['deduplication_key' => 'same', 'event_id' => $eventId]);
            self::assertGreaterThan(0, $first);
            self::assertSame($first, $publisher->publishNotification('MSS_Test', 'Updated', 'Another message', 'info',
                ['deduplication_key' => 'same']));
            $row = $db->fetchRow("SELECT * FROM $notifications WHERE entity_id = ?", [$first]);
            self::assertSame(2, (int) $row['occurrences']);
            self::assertSame('warning', $row['severity']);
            self::assertSame('Updated', $row['title']);
            self::assertNull($row['event_id']);
            $otherStore = $publisher->publishNotification('MSS_Test', 'Alert', 'A message', 'warning',
                ['deduplication_key' => 'same', 'store_id' => 0]);
            self::assertNotSame($first, $otherStore);
            self::assertTrue($publisher->markRead($first));
            $afterRead = $publisher->publishNotification('MSS_Test', 'Again', 'A message', 'critical',
                ['deduplication_key' => 'same']);
            self::assertNotSame($first, $afterRead);
            $db->update($resource->getTableName('mss_security_notification'),
                ['expires_at' => '2000-01-01 00:00:00'], ['entity_id = ?' => $afterRead]);
            self::assertNotSame($afterRead, $publisher->publishNotification('MSS_Test', 'Expired again', 'A message', 'warning',
                ['deduplication_key' => 'same']));
            $db->update($resource->getTableName('mss_security_event'), ['created_at' => '2000-01-01 00:00:00'], ['entity_id = ?' => $eventId]);
            self::assertSame(1, $publisher->purgeEvents('2020-01-01 00:00:00', 1, 1));
            self::assertSame(1, (int) $db->fetchOne("SELECT COUNT(*) FROM $events"));
            $db->beginTransaction();
            try {
                $rolledBack = $publisher->publishEvent('MSS_Test', 'audit.temporary', 'Temporary event', 'info');
                self::assertGreaterThan(0, $rolledBack);
            } finally {
                $db->rollBack();
            }
            self::assertSame(1, (int) $db->fetchOne("SELECT COUNT(*) FROM $events"));
        } finally {
            $db->query("DROP TEMPORARY TABLE IF EXISTS $notifications");
            $db->query("DROP TEMPORARY TABLE IF EXISTS $events");
        }
    }
    /** Requires an explicitly disposable Magento database with the new declarative schema applied. */
    public function testConcurrentPublishersShareOneActiveNotification(): void
    {
        if (getenv('MSS_SECURITY_TEST_DISPOSABLE_DB') !== '1') {
            self::markTestSkipped('Set MSS_SECURITY_TEST_DISPOSABLE_DB=1 only against an upgraded disposable database.');
        }
        $bootstrap = Bootstrap::create(BP, $_SERVER);
        $resource = $bootstrap->getObjectManager()->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $table = $resource->getTableName('mss_security_notification');
        $source = 'MSS_Concurrent_' . bin2hex(random_bytes(6));
        $key = 'same';
        $code = <<<'CODE'
require "app/bootstrap.php";
$bootstrap = \Magento\Framework\App\Bootstrap::create(BP, $_SERVER);
$publisher = $bootstrap->getObjectManager()->get(\MSS\Security\Api\RecordPublisherInterface::class);
$id = $publisher->publishNotification($argv[1], 'Concurrent alert', 'Concurrent message', 'warning', ['deduplication_key' => $argv[2]]);
if (!$id) { exit(2); }
echo $id;
CODE;
        $processes = [];
        try {
            for ($i = 0; $i < 2; ++$i) {
                $processes[] = proc_open([PHP_BINARY, '-r', $code, $source, $key],
                    [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, BP);
                self::assertIsResource($processes[$i]);
                $streams[$i] = $pipes;
                fclose($pipes[0]);
            }
            $ids = [];
            foreach ($processes as $i => $process) {
                $ids[] = (int) stream_get_contents($streams[$i][1]);
                $errors = stream_get_contents($streams[$i][2]);
                fclose($streams[$i][1]);
                fclose($streams[$i][2]);
                self::assertSame(0, proc_close($process), $errors);
            }
            self::assertGreaterThan(0, $ids[0]);
            self::assertSame($ids[0], $ids[1]);
            $rows = $db->fetchAll($db->select()->from($table)->where('source = ?', $source));
            self::assertCount(1, $rows);
            self::assertSame(2, (int) $rows[0]['occurrences']);
        } finally {
            $db->delete($table, ['source = ?' => $source]);
        }
    }
}
