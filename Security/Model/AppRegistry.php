<?php

declare(strict_types=1);

namespace MSS\Security\Model;

use Magento\Framework\AuthorizationInterface;

class AppRegistry
{
    private AuthorizationInterface $authorization;
    private array $apps;

    public function __construct(AuthorizationInterface $authorization, array $apps = [])
    {
        $this->authorization = $authorization;
        $this->apps = $apps;
    }

    public function getVisibleApps(): array
    {
        $visible = [];
        foreach ($this->apps as $id => $app) {
            if (!is_string($id) || !is_array($app)) {
                continue;
            }
            foreach (['title', 'icon', 'route', 'resource'] as $required) {
                if (!isset($app[$required]) || !is_string($app[$required]) || $app[$required] === '') {
                    continue 2;
                }
            }
            if (!preg_match('#^[A-Za-z0-9_]+(?:/[A-Za-z0-9_]+)*$#D', $app['route'])
                || !preg_match('#^[A-Za-z][A-Za-z0-9_]*::[A-Za-z0-9_][A-Za-z0-9_./-]*$#D', $app['icon'])
                || str_contains($app['icon'], '..')) {
                continue;
            }
            if (!$this->authorization->isAllowed($app['resource'])) {
                continue;
            }
            $app['id'] = $id;
            $visible[] = $app;
        }

        usort($visible, static function (array $left, array $right): int {
            if ($left['id'] === 'general') {
                return -1;
            }
            if ($right['id'] === 'general') {
                return 1;
            }
            return ((int) ($left['sortOrder'] ?? 100) <=> (int) ($right['sortOrder'] ?? 100))
                ?: strcmp($left['id'], $right['id']);
        });
        return $visible;
    }
}
