<?php
declare(strict_types=1);

namespace MSS\Security\Model\License;

use Magento\Framework\HTTP\Client\Curl;

final class TezusWebsiteClient implements RemoteClientInterface
{
    private const URL = 'https://tezus.com.br/';

    private Curl $http;

    public function __construct(Curl $http)
    {
        $this->http = $http;
    }

    public function validate(string $key, string $installationId, string $version): array
    {
        // The website is not a license API. Never send the key or installation data to it.
        $this->http->setTimeout(5);
        $this->http->setOption(CURLOPT_CONNECTTIMEOUT, 3);
        $this->http->setOption(CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);
        $this->http->setOption(CURLOPT_SSL_VERIFYPEER, true);
        $this->http->setOption(CURLOPT_SSL_VERIFYHOST, 2);
        $this->http->setOption(CURLOPT_FOLLOWLOCATION, false);

        try {
            $this->http->get(self::URL);
        } catch (\Throwable $error) {
            // Until a license API exists, network errors cannot validate a license either.
        }

        return ['status' => 'invalid'];
    }
}
