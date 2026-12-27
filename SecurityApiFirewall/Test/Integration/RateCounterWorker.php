<?php
declare(strict_types=1);

require dirname(__DIR__, 6) . '/app/bootstrap.php';

$bootstrap = \Magento\Framework\App\Bootstrap::create(BP, $_SERVER);
$counter = $bootstrap->getObjectManager()->get(\MSS\SecurityApiFirewall\Model\RateLimit\Counter::class);
$started = microtime(true);
$count = $counter->increment($argv[1], 120, 180);
echo $count, ' ', round((microtime(true) - $started) * 1000, 3), PHP_EOL;
