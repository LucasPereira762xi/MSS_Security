<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Test\Unit;

use Magento\Framework\App\Request\Http;
use MSS\SecurityApiFirewall\Model\GraphQl\RequestReader;
use PHPUnit\Framework\TestCase;

class GraphQlRequestReaderTest extends TestCase
{
    public function testGetAndPostReadTheSameQueryWithoutPersistingVariables(): void
    {
        $get = $this->createMock(Http::class);
        $get->method('isGet')->willReturn(true);
        $get->method('getParam')->with('query')->willReturn('{ __typename }');
        $post = $this->createMock(Http::class);
        $post->method('isPost')->willReturn(true);
        $post->method('getContent')->willReturn('{"query":"{ __typename }","variables":{"secret":"value"}}');
        self::assertSame('{ __typename }', (new RequestReader())->read($get, 0));
        self::assertSame('{ __typename }', (new RequestReader())->read($post, 0));
    }

    public function testUnsupportedBatchIsRejectedBeforeAnyResolver(): void
    {
        $post = $this->createMock(Http::class);
        $post->method('isPost')->willReturn(true);
        $post->method('getContent')->willReturn('[{"query":"{ __typename }"}]');
        $this->expectException(\InvalidArgumentException::class);
        (new RequestReader())->read($post, 0);
    }

    public function testEmptyJsonObjectKeepsNativeMissingQueryHandling(): void
    {
        $post = $this->createMock(Http::class);
        $post->method('isPost')->willReturn(true);
        $post->method('getContent')->willReturn('{}');
        self::assertNull((new RequestReader())->read($post, 0));
    }

    public function testByteLimitIsCheckedBeforeJsonDecode(): void
    {
        $post = $this->createMock(Http::class);
        $post->method('isPost')->willReturn(true);
        $post->method('getContent')->willReturn(str_repeat('x', 100));
        $this->expectException(\LengthException::class);
        (new RequestReader())->read($post, 10);
    }
}
