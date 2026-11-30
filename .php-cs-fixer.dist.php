<?php

declare(strict_types=1);

/**
 * Code style for the Westyx Nexus PHP SDK.
 *
 * PSR-12 plus a small set of rules that keep diffs readable: ordered imports,
 * no unused imports, trailing commas in multi-line calls, and a consistent
 * short-array / strict-types style.
 *
 * The test suite is formatted like the source. A style rule the tests are
 * exempt from is a rule that stops applying the moment code moves.
 */
$finder = (new PhpCsFixer\Finder())
    ->in([__DIR__ . '/src', __DIR__ . '/tests', __DIR__ . '/config'])
    ->name('*.php');

return (new PhpCsFixer\Config())
    ->setRiskyAllowed(true)
    ->setRules([
        '@PSR12' => true,
        'array_syntax' => ['syntax' => 'short'],
        'binary_operator_spaces' => ['default' => 'single_space'],
        'blank_line_before_statement' => [
            'statements' => ['return', 'throw', 'try'],
        ],
        'declare_strict_types' => true,
        'no_unused_imports' => true,
        'ordered_imports' => ['sort_algorithm' => 'alpha'],
        'single_quote' => true,
        'trailing_comma_in_multiline' => ['elements' => ['arrays', 'arguments', 'parameters']],
        'no_superfluous_phpdoc_tags' => false,
        'phpdoc_align' => false,
        'phpdoc_separation' => false,
        'concat_space' => ['spacing' => 'one'],
        'native_function_invocation' => false,
    ])
    ->setFinder($finder);
