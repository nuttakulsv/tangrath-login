<?php

declare(strict_types=1);

namespace Nuttakulsv\TangRath;

/** Text you have no scope for is empty. */
final class User
{
    public readonly string $sub;
    public readonly string $citizenId;
    public readonly bool $citizenIdVerified;
    public readonly string $givenName;
    public readonly string $familyName;
    public readonly string $name;
    public readonly string $email;
    public readonly bool $emailVerified;
    public readonly string $phoneNumber;
    public readonly bool $phoneNumberVerified;
    /** Identity assurance level, such as 1.3 or 2.3. 0 when DGA did not say. */
    public readonly float $ial;

    /** @param array<string, mixed> $claims everything, as DGA sent it */
    public function __construct(public readonly array $claims)
    {
        $text = static fn (string $k): string => is_string($claims[$k] ?? null) || is_int($claims[$k] ?? null) || is_float($claims[$k] ?? null) ? (string) $claims[$k] : '';
        $yes = static fn (string $k): bool => ($claims[$k] ?? null) === true || strtolower($text($k)) === 'true'; // sent as text by some versions
        $this->sub = $text('sub');
        $this->citizenId = $text('citizen_id');
        $this->citizenIdVerified = $yes('citizen_id_verified');
        $this->givenName = $text('given_name');
        $this->familyName = $text('family_name');
        $this->name = $text('name') !== '' ? $text('name') : trim("$this->givenName $this->familyName");
        $this->email = $text('email');
        $this->emailVerified = $yes('email_verified');
        $this->phoneNumber = $text('phone_number');
        $this->phoneNumberVerified = $yes('phone_number_verified');
        $this->ial = is_numeric($text('ial_level')) ? (float) $text('ial_level') : 0.0;
    }
}
