<?php
namespace n2n\util\crypt;

use PHPUnit\Framework\TestCase;
use n2n\util\crypt\symmetric\SymmetricCryptUtils;
use n2n\util\crypt\symmetric\EncryptedSecret;
use n2n\util\crypt\symmetric\SymmetricAlgorithm;
use n2n\util\crypt\ex\DecryptionFailedException;
use n2n\util\attr\InvalidAttributeException;
use n2n\util\attr\MissingAttributeFieldException;
use n2n\util\attr\AttributesException;
use n2n\util\crypt\PlainSecret;

class SymmetricCryptUtilsTest extends TestCase {
	function testEncryptDecryptRoundtrip(): void {
		$encryptedSecret = SymmetricCryptUtils::encrypt(PlainSecret::from('very secret data'), str_repeat('s', 32));

		$this->assertSame('very secret data', SymmetricCryptUtils::decrypt($encryptedSecret, str_repeat('s', 32))->reveal());
	}

	function testSamePlaintextEncryptedTwiceProducesDifferentPayloads(): void {
		$encryptedSecretOne = SymmetricCryptUtils::encrypt(PlainSecret::from('secret-data'), str_repeat('s', 32));
		$encryptedSecretTwo = SymmetricCryptUtils::encrypt(PlainSecret::from('secret-data'), str_repeat('s', 32));

		$this->assertNotSame($encryptedSecretOne->toJson(), $encryptedSecretTwo->toJson());
	}

	function testJsonRoundtrip(): void {
		$encryptedSecret = SymmetricCryptUtils::encrypt(PlainSecret::from('secret-data'), str_repeat('s', 32));

		$this->assertArrayNotHasKey('algorithm', $encryptedSecret->toArray());
		$this->assertSame($encryptedSecret->toArray(), EncryptedSecret::fromJson($encryptedSecret->toJson())->toArray());
	}

	function testFromJsonRejectsInvalidJson(): void {
		$this->expectException(AttributesException::class);

		EncryptedSecret::fromJson('not json');
	}

	function testCompactStringRoundtrip(): void {
		$encryptedSecret = SymmetricCryptUtils::encrypt(PlainSecret::from('secret-data'), str_repeat('s', 32));
		$compactString = $encryptedSecret->toCompactString();

		$this->assertSame(base64_encode($encryptedSecret->nonce) . '.' . base64_encode($encryptedSecret->tag) . '.'
				. base64_encode($encryptedSecret->ciphertext), $compactString);
		$this->assertSame($encryptedSecret->toArray(), EncryptedSecret::fromCompactString($compactString)->toArray());
		$this->assertSame('secret-data', SymmetricCryptUtils::decrypt(EncryptedSecret::fromCompactString($compactString),
				str_repeat('s', 32))->reveal());
	}

	function testCompactStringNeedsNoHtmlEscaping(): void {
		$compactString = SymmetricCryptUtils::encrypt(PlainSecret::from('secret-data'), str_repeat('s', 32))
				->toCompactString();

		$this->assertSame($compactString, htmlspecialchars($compactString, ENT_QUOTES));
	}

	/**
	 * @dataProvider invalidCompactStrings
	 */
	function testFromCompactStringRejectsInvalidString(string $compactString): void {
		$this->expectException(AttributesException::class);

		EncryptedSecret::fromCompactString($compactString);
	}

	static function invalidCompactStrings(): array {
		return ['empty' => [''], 'one part' => ['abc'], 'two parts' => ['a.b'], 'four parts' => ['a.b.c.d'],
				'invalid base64' => ['!!.!!.!!']];
	}

	function testFieldsAreRawBytes(): void {
		$encryptedSecret = SymmetricCryptUtils::encrypt(PlainSecret::from('secret-data'), str_repeat('s', 32));

		$this->assertSame(SymmetricCryptUtils::NONCE_LENGTH, strlen($encryptedSecret->nonce));
		$this->assertSame(SymmetricCryptUtils::TAG_LENGTH, strlen($encryptedSecret->tag));
		$this->assertSame(strlen('secret-data'), strlen($encryptedSecret->ciphertext));
	}

	function testRawBytesContainingSeparatorRoundtrip(): void {
		$encryptedSecret = new EncryptedSecret("a.b\0", '...', "\xff.\x00");

		$this->assertEquals($encryptedSecret, EncryptedSecret::fromCompactString($encryptedSecret->toCompactString()));
		$this->assertEquals($encryptedSecret, EncryptedSecret::fromJson($encryptedSecret->toJson()));
	}

	function testDebugInfoShowsBase64(): void {
		$encryptedSecret = SymmetricCryptUtils::encrypt(PlainSecret::from('secret-data'), str_repeat('s', 32));

		$this->assertSame($encryptedSecret->toArray(), $encryptedSecret->__debugInfo());
	}

	/**
	 * @throws InvalidAttributeException
	 * @throws MissingAttributeFieldException
	 */
	function testEncryptedSecretRejectsInvalidPayload(): void {
		$this->expectException(AttributesException::class);

		EncryptedSecret::fromArray(['nonce' => 'nonce', 'tag' => 'tag', 'ciphertext' => 123]);
	}

	function testCanUseSupportedAlgorithm(): void {
		$encryptedSecret = SymmetricCryptUtils::encrypt(PlainSecret::from('secret-data'), str_repeat('s', 16), null,
				SymmetricAlgorithm::AES_128_GCM);

		$this->assertSame('secret-data', SymmetricCryptUtils::decrypt($encryptedSecret, str_repeat('s', 16), null,
				SymmetricAlgorithm::AES_128_GCM)->reveal());
	}

	function testDecryptFailsIfWrongAlgorithmIsUsed(): void {
		$encryptedSecret = SymmetricCryptUtils::encrypt(PlainSecret::from('secret-data'), str_repeat('s', 16), null,
				SymmetricAlgorithm::AES_128_GCM);

		$this->expectException(DecryptionFailedException::class);
		SymmetricCryptUtils::decrypt($encryptedSecret, str_repeat('s', 16));
	}

	function testDecryptFailsIfCiphertextIsModified(): void {
		$encryptedSecret = SymmetricCryptUtils::encrypt(PlainSecret::from('secret-data'), str_repeat('s', 32));

		$this->expectException(DecryptionFailedException::class);
		SymmetricCryptUtils::decrypt($this->tamper($encryptedSecret, 'ciphertext'), str_repeat('s', 32));
	}

	function testDecryptFailsIfTagIsModified(): void {
		$encryptedSecret = SymmetricCryptUtils::encrypt(PlainSecret::from('secret-data'), str_repeat('s', 32));

		$this->expectException(DecryptionFailedException::class);
		SymmetricCryptUtils::decrypt($this->tamper($encryptedSecret, 'tag'), str_repeat('s', 32));
	}

	/**
	 * @dataProvider truncatedTagLengths
	 */
	function testDecryptFailsIfTagIsTruncated(int $tagLength): void {
		$encryptedSecret = SymmetricCryptUtils::encrypt(PlainSecret::from('secret-data'), str_repeat('s', 32));
		$truncatedTag = substr($encryptedSecret->tag, 0, $tagLength);

		$this->expectException(DecryptionFailedException::class);
		SymmetricCryptUtils::decrypt(new EncryptedSecret($encryptedSecret->nonce, $truncatedTag,
				$encryptedSecret->ciphertext), str_repeat('s', 32));
	}

	static function truncatedTagLengths(): array {
		return ['15 bytes' => [15], '12 bytes' => [12], '8 bytes' => [8], '4 bytes' => [4], '1 byte' => [1],
				'empty' => [0]];
	}

	function testEncryptedTagHasFullLength(): void {
		$encryptedSecret = SymmetricCryptUtils::encrypt(PlainSecret::from('secret-data'), str_repeat('s', 32));

		$this->assertSame(SymmetricCryptUtils::TAG_LENGTH, strlen($encryptedSecret->tag));
	}

	/**
	 * @dataProvider encryptedSecretFieldNames
	 */
	function testFromArrayRejectsInvalidBase64(string $field): void {
		$data = SymmetricCryptUtils::encrypt(PlainSecret::from('secret-data'), str_repeat('s', 32))->toArray();
		$data[$field] = '!!not-base64!!';

		$this->expectException(AttributesException::class);
		EncryptedSecret::fromArray($data);
	}

	static function encryptedSecretFieldNames(): array {
		return ['nonce' => ['nonce'], 'tag' => ['tag'], 'ciphertext' => ['ciphertext']];
	}

	function testDecryptFailsIfNonceIsModified(): void {
		$encryptedSecret = SymmetricCryptUtils::encrypt(PlainSecret::from('secret-data'), str_repeat('s', 32));

		$this->expectException(DecryptionFailedException::class);
		SymmetricCryptUtils::decrypt($this->tamper($encryptedSecret, 'nonce'), str_repeat('s', 32));
	}

	function testDecryptFailsIfAadChanges(): void {
		$encryptedSecret = SymmetricCryptUtils::encrypt(PlainSecret::from('secret-data'), str_repeat('s', 32),
				'aad-a');

		$this->expectException(DecryptionFailedException::class);
		SymmetricCryptUtils::decrypt($encryptedSecret, str_repeat('s', 32), 'aad-b');
	}

	function testNullAadRoundtrip(): void {
		$encryptedSecret = SymmetricCryptUtils::encrypt(PlainSecret::from('secret-data'), str_repeat('s', 32), null);

		$this->assertSame('secret-data', SymmetricCryptUtils::decrypt($encryptedSecret, str_repeat('s', 32), null)
				->reveal());
	}

	function testPlainSecretRepresentationIsRedacted(): void {
		$plainSecret = PlainSecret::from('secret-data');

		$this->assertSame('[REDACTED]', (string) $plainSecret);
		$this->assertSame(['value' => '[REDACTED]'], $plainSecret->__debugInfo());
		$this->assertSame('[REDACTED]', $plainSecret->jsonSerialize());
	}

	/**
	 * @throws InvalidAttributeException
	 * @throws MissingAttributeFieldException
	 */
	private function tamper(EncryptedSecret $encryptedSecret, string $field): EncryptedSecret {
		$data = $encryptedSecret->toArray();
		$raw = base64_decode($data[$field], true);
		$raw[0] = chr(ord($raw[0]) ^ 1);
		$data[$field] = base64_encode($raw);
		return EncryptedSecret::fromArray($data);
	}
}
