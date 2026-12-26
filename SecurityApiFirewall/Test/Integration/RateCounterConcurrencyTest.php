<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Integration;

use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\ResourceConnection;
use PHPUnit\Framework\TestCase;

class RateCounterConcurrencyTest extends TestCase
{
    public function testConcurrentWorkersCannotExceedLimit(): void
    {
        $om = Bootstrap::create(BP, $_SERVER)->getObjectManager();
        $resource = $om->get(ResourceConnection::class);
        $db = $resource->getConnection();
        $tableName = $resource->getTableName('mss_api_firewall_rate_bucket');
        $quotedTable = $db->quoteIdentifier($tableName);
        // Magento's table metadata cache can report a recently dropped test table as present.
        $created = (int) $db->fetchOne('SELECT COUNT(*) FROM information_schema.tables '
            . 'WHERE table_schema = DATABASE() AND table_name = ?', [$tableName]) === 0;
        if ($created) {
            $db->query('CREATE TABLE ' . $quotedTable . ' (
                bucket_key VARCHAR(64) NOT NULL PRIMARY KEY, window_start INT UNSIGNED NOT NULL,
                reset_at INT UNSIGNED NOT NULL, request_count INT UNSIGNED NOT NULL,
                KEY (reset_at)
            ) ENGINE=InnoDB');
        }
        $key = hash('sha256', 'mss_rate_concurrency_' . bin2hex(random_bytes(12)));
        $workers = [];
        try {
            for ($i = 0; $i < 16; ++$i) {
                $command = escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__DIR__ . '/RateCounterWorker.php')
                    . ' ' . escapeshellarg($key);
                $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, BP);
                if (!is_resource($process)) {
                    self::fail('Could not start rate counter worker');
                }
                $workers[] = [$process, $pipes];
            }
            $counts = [];
            $latencies = [];
            foreach ($workers as [$process, $pipes]) {
                $stdout = trim(stream_get_contents($pipes[1]));
                $stderr = trim(stream_get_contents($pipes[2]));
                fclose($pipes[1]);
                fclose($pipes[2]);
                self::assertSame(0, proc_close($process), $stderr);
                [$count, $milliseconds] = explode(' ', $stdout, 2);
                $counts[] = (int) $count;
                $latencies[] = (float) $milliseconds;
            }
            sort($counts);
            self::assertSame(range(1, 16), $counts);
            self::assertSame(3, count(array_filter($counts, static fn (int $count): bool => $count <= 3)));
            self::assertCount(16, $latencies);
            fwrite(STDERR, sprintf('Rate counter workers: mean %.3f ms, max %.3f ms; 2 SQL statements per increment.'
                . PHP_EOL, array_sum($latencies) / count($latencies), max($latencies)));
        } finally {
            $db->delete($tableName, ['bucket_key = ?' => $key]);
            if ($created) {
                $db->query('DROP TABLE ' . $quotedTable);
            }
        }
    }
}
