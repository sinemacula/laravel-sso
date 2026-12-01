<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Sso\Events;

/**
 * A domain-made link was suspended and resolves nothing until a confirming
 * `link` flow.
 *
 * @api
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
final readonly class LinkSuspended extends LinkEvent {}
