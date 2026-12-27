<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\Ip;

final class ClientIpResolver
{
    /**
     * X-Forwarded-For is considered only when the immediate socket peer is trusted.
     * Walk right to left so text inserted by an untrusted client cannot win.
     *
     * @param string[] $trustedProxies Canonical proxy networks, separate from client allowlists.
     */
    public static function resolve(?string $peer, ?string $forwardedFor, array $trustedProxies): ?string
    {
        if ($peer === null || filter_var($peer, FILTER_VALIDATE_IP) === false) {
            return null;
        }
        $peer = inet_ntop(inet_pton($peer));
        if (!Networks::contains($trustedProxies, $peer)) {
            return $peer;
        }
        if ($forwardedFor === null || trim($forwardedFor) === '' || strlen($forwardedFor) > 4096) {
            return null;
        }
        $chain = explode(',', $forwardedFor);
        if (count($chain) > 32) {
            return null;
        }
        $addresses = [];
        foreach ($chain as $entry) {
            $entry = trim($entry);
            if (filter_var($entry, FILTER_VALIDATE_IP) === false) {
                return null;
            }
            $addresses[] = inet_ntop(inet_pton($entry));
        }
        for ($i = count($addresses) - 1; $i >= 0; --$i) {
            if (!Networks::contains($trustedProxies, $addresses[$i])) {
                return $addresses[$i];
            }
        }
        return $addresses[0] ?? null;
    }
}
