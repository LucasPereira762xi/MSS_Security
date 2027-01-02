<?php
declare(strict_types=1);

namespace MSS\SecurityApiFirewall\Model\GraphQl;

use GraphQL\Language\AST\FieldNode;
use GraphQL\Language\AST\FragmentDefinitionNode;
use GraphQL\Language\AST\FragmentSpreadNode;
use GraphQL\Language\AST\InlineFragmentNode;
use GraphQL\Language\AST\OperationDefinitionNode;
use GraphQL\Language\AST\SelectionSetNode;
use GraphQL\Language\Parser;

/** Inspects actual root field names. Aliases and operation labels never become policy keys. */
class Inspector
{
    public function inspect(string $query, int $maxNodes = 10000): array
    {
        $document = Parser::parse($query);
        $operations = [];
        $fragments = [];
        foreach ($document->definitions as $definition) {
            if ($definition instanceof OperationDefinitionNode) {
                $operations[] = $definition;
            } elseif ($definition instanceof FragmentDefinitionNode) {
                $fragments[$definition->name->value] = $definition;
            }
        }
        // This Magento controller never passes operationName into QueryProcessor.
        if (count($operations) !== 1) {
            throw new \InvalidArgumentException('Exactly one GraphQL operation is required');
        }
        $type = ucfirst((string) $operations[0]->operation);
        if (!in_array($type, ['Query', 'Mutation', 'Subscription'], true)) {
            throw new \InvalidArgumentException('Unknown GraphQL operation');
        }
        $fields = [];
        $nodes = 0;
        $depth = 0;
        $introspection = false;
        $walk = function (SelectionSetNode $selectionSet, int $level, array $path) use (
            &$walk, &$fields, &$nodes, &$depth, &$introspection, $fragments, $type, $maxNodes
        ): void {
            foreach ($selectionSet->selections as $selection) {
                if ($selection instanceof FieldNode) {
                    ++$nodes;
                    if ($nodes > max(1, min($maxNodes, 10000)) || $level > 1000) {
                        throw new \InvalidArgumentException('GraphQL traversal limit exceeded');
                    }
                    $depth = max($depth, $level);
                    $name = (string) $selection->name->value;
                    if ($level === 1) {
                        if ($name === '__schema' || $name === '__type') {
                            $introspection = true;
                        } elseif ($name !== '__typename') {
                            $fields[$type . '.' . $name] = true;
                        }
                    }
                    if ($selection->selectionSet !== null) {
                        $walk($selection->selectionSet, $level + 1, $path);
                    }
                } elseif ($selection instanceof InlineFragmentNode) {
                    $walk($selection->selectionSet, $level, $path);
                } elseif ($selection instanceof FragmentSpreadNode) {
                    $name = (string) $selection->name->value;
                    if (!isset($fragments[$name]) || isset($path[$name])) {
                        throw new \InvalidArgumentException('Invalid GraphQL fragment');
                    }
                    $nextPath = $path;
                    $nextPath[$name] = true;
                    $walk($fragments[$name]->selectionSet, $level, $nextPath);
                }
            }
        };
        $walk($operations[0]->selectionSet, 1, []);
        return ['fields' => array_keys($fields), 'depth' => $depth, 'nodes' => $nodes,
            'introspection' => $introspection, 'operation' => $type];
    }
}
