<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Sso\Events;

/**
 * A link reservation was activated by the redemption of its handoff.
 *
 * Tell the person on their existing channels, never at the provider's email.
 *
 * @api
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class LinkActivated extends LinkEvent {}
