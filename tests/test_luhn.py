from log_anonymizer.luhn import is_luhn_valid


class TestIsLuhnValid:
    def test_accepts_known_valid_numbers(self) -> None:
        assert is_luhn_valid("4111111111111111")
        assert is_luhn_valid("4012 8888 8888 1881")
        assert is_luhn_valid("378282246310005")

    def test_rejects_invalid_checksum(self) -> None:
        assert not is_luhn_valid("4111111111111112")

    def test_rejects_non_digit_noise(self) -> None:
        assert not is_luhn_valid("4111-xxxx-1111-1111")

    def test_rejects_lengths_outside_supported_range(self) -> None:
        assert not is_luhn_valid("411111111111")
        assert not is_luhn_valid("41111111111111111111")
