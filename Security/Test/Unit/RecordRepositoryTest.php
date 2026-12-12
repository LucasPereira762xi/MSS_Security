<?php
declare(strict_types=1);

namespace MSS\Security\Test\Unit;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use MSS\Security\Model\RecordInput;
use MSS\Security\Model\RecordRepository;
use PHPUnit\Framework\TestCase;

class RecordRepositoryTest extends TestCase
{
    public function testPublisherStoresOnlyValidatedFields(): void
    {
        $db = $this->createMock(AdapterInterface::class);
        $db->expects(self::once())->method('insert')->with('mss_security_event', self::callback(static function (array $row): bool {
            return $row['source'] === 'Fixture' && $row['type'] === 'login'
                && $row['description'] === 'Blocked login' && $row['severity'] === 'warning'
                && isset($row['created_at']) && count($row) === 5;
        }));
        $resource = $this->createMock(ResourceConnection::class);
        $resource->method('getConnection')->willReturn($db);
        $resource->method('getTableName')->willReturnArgument(0);
        (new RecordRepository($resource, new RecordInput()))->publishEvent('Fixture', 'login', 'Blocked login', 'warning');
    }
}
