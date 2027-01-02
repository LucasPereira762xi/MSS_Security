<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\GraphQl;

use Magento\Framework\App\Request\Http;

class RequestReader
{
    public function read(Http $request, int $maxBytes): ?string
    {
        if ($request->isPost()) {
            $body = (string) $request->getContent();
            if ($maxBytes > 0 && strlen($body) > $maxBytes) {
                throw new \LengthException('GraphQL request exceeds byte limit');
            }
            $data = json_decode($body);
            if ($data === null) {
                return null; // Preserve Magento's native JSON error.
            }
            if (is_array($data)) {
                throw new \InvalidArgumentException('GraphQL batching is unsupported');
            }
            return is_object($data) && is_string($data->query ?? null) ? $data->query : null;
        }
        if ($request->isGet()) {
            $query = $request->getParam('query');
            if (!is_string($query)) {
                return null;
            }
            if ($maxBytes > 0 && strlen($query) > $maxBytes) {
                throw new \LengthException('GraphQL query exceeds byte limit');
            }
            return $query;
        }
        return null;
    }
}
