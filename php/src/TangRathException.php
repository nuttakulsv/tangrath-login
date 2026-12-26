<?php

declare(strict_types=1);

namespace Nuttakulsv\TangRath;

final class TangRathException extends \RuntimeException
{
    /** @param 'denied'|'state'|'token'|'ial'|'http' $reason */
    public function __construct(public readonly string $reason, string $message, ?\Throwable $previous = null)
    {
        parent::__construct($message, 0, $previous);
    }
}
