<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Sso\Events;

/**
 * A person confirmed a link through the `link` purpose, clearing its domain
 * provenance and any suspension for good.
 *
 * @api
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class LinkConfirmed extends LinkEvent {}
