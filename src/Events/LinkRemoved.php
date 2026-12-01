<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Sso\Events;

/**
 * A link was removed, with the identity's sessions through the connection.
 *
 * @api
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class LinkRemoved extends LinkEvent {}
