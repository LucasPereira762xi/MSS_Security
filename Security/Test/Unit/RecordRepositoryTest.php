<?php
declare(strict_types=1);

namespace MSS\Security\Test\Unit;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use MSS\Security\Model\RecordInput;
use MSS\Security\Model\RecordRepository;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

class RecordRepositoryTest extends TestCase
{
    public function testLegacyFourArgumentsReturnPersistedId(): void
    {
        $db = $this->createMock(AdapterInterface::class);
        $db->expects(self::once())->method('insert')->with('mss_security_event', self::callback(static function (array $row): bool {
            return $row['source'] === 'Fixture' && $row['type'] === 'login'
                && $row['description'] === 'Blocked login' && $row['severity'] === 'warning'
                && $row['occurred_at'] === $row['created_at'] && $row['metadata'] === null;
        }));
        $db->method('fetchOne')->willReturn('42');
        $repository = $this->repository($db);
        self::assertSame(42, $repository->publishEvent('Fixture', 'login', 'Blocked login', 'warning'));
    }

    public function testInvalidInputNeverWrites(): void
    {
        $db = $this->createMock(AdapterInterface::class);
        $db->expects(self::never())->method('insert');
        $db->expects(self::never())->method('insertOnDuplicate');
        $this->expectException(\InvalidArgumentException::class);
        $this->repository($db)->publishNotification('Fixture', 'Title', 'Message', 'warning', ['unexpected' => 'value']);
    }

    public function testOperationalInsertFailureReturnsNullAndLogsSafeFields(): void
    {
        $db = $this->createMock(AdapterInterface::class);
        $db->method('insert')->willThrowException(new \PDOException('SQL with a sensitive value'));
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::once())->method('error')->with(self::callback(static function ($message): bool {
            return str_contains($message, 'event') && !str_contains($message, 'sensitive');
        }), self::anything());
        self::assertNull($this->repository($db, $logger)->publishEvent('Fixture', 'login', 'Blocked login', 'warning'));
    }

    public function testDeduplicatedNotificationUsesAtomicUpsertAndReturnsId(): void
    {
        $db = $this->createMock(AdapterInterface::class);
        $db->expects(self::once())->method('insertOnDuplicate')->with('mss_security_notification',
            self::callback(static function (array $row): bool {
                return $row['active_hash'] === hash('sha256', json_encode(['Fixture', null, 'alert']))
                    && $row['occurrences'] === 1 && $row['is_read'] === 0;
            }), self::arrayHasKey('entity_id'));
        $db->method('fetchOne')->willReturn('42');
        self::assertSame(42, $this->repository($db)->publishNotification('Fixture', 'Title', 'Message', 'critical',
            ['deduplication_key' => 'alert']));
    }

    public function testDeduplicationUsesNormalizedSource(): void
    {
        $hashes = [];
        $db = $this->createMock(AdapterInterface::class);
        $db->method('insertOnDuplicate')->willReturnCallback(static function ($table, array $row) use (&$hashes): int {
            $hashes[] = $row['active_hash'];
            return 1;
        });
        $db->method('fetchOne')->willReturn('42');
        $repository = $this->repository($db);
        $repository->publishNotification(' Fixture ', 'Title', 'Message', 'warning', ['deduplication_key' => 'same']);
        $repository->publishNotification('Fixture', 'Title', 'Message', 'warning', ['deduplication_key' => 'same']);
        self::assertSame($hashes[0], $hashes[1]);
    }

    public function testMarkReadReleasesActiveHash(): void
    {
        $db = $this->createMock(AdapterInterface::class);
        $db->expects(self::once())->method('update')->with('mss_security_notification',
            self::callback(static fn (array $fields): bool => $fields['is_read'] === 1 && array_key_exists('active_hash', $fields) && $fields['active_hash'] === null),
            self::anything())->willReturn(1);
        self::assertTrue($this->repository($db)->markRead(12));
    }

    private function repository(AdapterInterface $db, ?LoggerInterface $logger = null): RecordRepository
    {
        $resource = $this->createMock(ResourceConnection::class);
        $resource->method('getConnection')->willReturn($db);
        $resource->method('getTableName')->willReturnArgument(0);
        return new RecordRepository($resource, new RecordInput(), $logger ?? $this->createMock(LoggerInterface::class));
    }
}
