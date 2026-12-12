<?php
declare(strict_types=1);

namespace MSS\Security\Test\Unit;

use Magento\Framework\HTTP\Client\Curl;
use MSS\Security\Model\License\TezusWebsiteClient;
use PHPUnit\Framework\TestCase;

class TezusWebsiteClientTest extends TestCase
{
    public function testWebsiteResponseNeverValidatesAndDoesNotTransmitLicense(): void
    {
        $http = $this->createMock(Curl::class);
        $options = [];
        $http->method('setOption')->willReturnCallback(static function ($name, $value) use (&$options): void {
            $options[$name] = $value;
        });
        $http->expects(self::once())->method('setTimeout')->with(5);
        $http->expects(self::once())->method('get')->with('https://tezus.com.br/');
        $http->method('getStatus')->willReturn(200);

        self::assertSame(['status' => 'invalid'], (new TezusWebsiteClient($http))->validate('secret-license', 'installation-1', '0.1.0'));
        self::assertSame(CURLPROTO_HTTPS, $options[CURLOPT_PROTOCOLS]);
        self::assertTrue($options[CURLOPT_SSL_VERIFYPEER]);
        self::assertSame(2, $options[CURLOPT_SSL_VERIFYHOST]);
        self::assertFalse($options[CURLOPT_FOLLOWLOCATION]);
        self::assertSame(3, $options[CURLOPT_CONNECTTIMEOUT]);
    }

    public function testTransportFailureIsAlsoInvalid(): void
    {
        $http = $this->createMock(Curl::class);
        $http->method('get')->willThrowException(new \RuntimeException('timeout'));

        self::assertSame(['status' => 'invalid'], (new TezusWebsiteClient($http))->validate('secret-license', 'installation-1', '0.1.0'));
    }
}
