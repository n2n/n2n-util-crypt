<?php
namespace n2n\util\crypt\symmetric;

use n2n\util\StringUtils;
use n2n\util\attr\AttributesException;
use n2n\util\attr\DataMap;
use n2n\util\attr\InvalidAttributeException;
use n2n\util\attr\MissingAttributeFieldException;
use n2n\util\ex\IllegalStateException;

/**
 * Result of {@see SymmetricCryptUtils::encrypt()}. The fields hold raw bytes.
 */
final class EncryptedSecret implements \JsonSerializable {
	/**
	 * Not part of the base64 alphabet, so it can't occur in the encoded fields.
	 */
	const COMPACT_SEPARATOR = '.';

	/**
	 * @param string $nonce raw bytes
	 * @param string $tag raw bytes
	 * @param string $ciphertext raw bytes
	 */
	function __construct(readonly string $nonce, readonly string $tag, readonly string $ciphertext) {
	}

	/**
	 * @throws InvalidAttributeException
	 * @throws MissingAttributeFieldException
	 * @throws AttributesException also if a field is not valid base64.
	 */
	static function fromJson(string $json): self {
		try {
			return self::fromArray(StringUtils::jsonDecode($json, true));
		} catch (\JsonException $e) {
			throw new AttributesException('Invalid encrypted secret: ' . $e->getMessage(), previous: $e);
		}
	}

	/**
	 * Parses the format created by {@see self::toArray()} (base64 encoded fields).
	 *
	 * @throws InvalidAttributeException
	 * @throws MissingAttributeFieldException
	 * @throws AttributesException if a field is not valid base64.
	 */
	static function fromArray(array $data): self {
		$dataMap = new DataMap($data);
		return new EncryptedSecret(self::base64Decode($dataMap->reqString('nonce', lenient: false)),
				self::base64Decode($dataMap->reqString('tag', lenient: false)),
				self::base64Decode($dataMap->reqString('ciphertext', lenient: false)));
	}

	function toJson(): string {
		try {
			return StringUtils::jsonEncode($this->toArray(), JSON_UNESCAPED_SLASHES);
		} catch (\JsonException $e) {
			throw new IllegalStateException('Invalid encrypted secret.', previous: $e);
		}
	}

	/**
	 * Parses the format created by {@see self::toCompactString()}.
	 *
	 * @throws AttributesException if the string doesn't consist of exactly three parts or a part is not valid base64.
	 */
	static function fromCompactString(string $compactString): self {
		$parts = explode(self::COMPACT_SEPARATOR, $compactString);
		if (count($parts) !== 3) {
			throw new AttributesException('Invalid encrypted secret: compact string must consist of three parts.');
		}

		return new EncryptedSecret(...array_map(self::base64Decode(...), $parts));
	}

	/**
	 * Compact representation (<code>nonce.tag.ciphertext</code>, each base64 encoded) for places where size matters.
	 */
	function toCompactString(): string {
		return implode(self::COMPACT_SEPARATOR, $this->toArray());
	}

	/**
	 * @return array{nonce: string, tag: string, ciphertext: string} base64 encoded fields
	 */
	function toArray(): array {
		return [
			'nonce' => base64_encode($this->nonce),
			'tag' => base64_encode($this->tag),
			'ciphertext' => base64_encode($this->ciphertext)
		];
	}

	function jsonSerialize(): array {
		return $this->toArray();
	}

	function __debugInfo(): array {
		return $this->toArray();
	}

	/**
	 * @throws AttributesException
	 */
	private static function base64Decode(string $value): string {
		$decoded = base64_decode($value, true);
		if ($decoded === false) {
			throw new AttributesException('Invalid encrypted secret: field is not valid base64.');
		}
		return $decoded;
	}
}
