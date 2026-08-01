from __future__ import annotations

from collections.abc import Callable, Iterable

import pytest

from log_anonymizer.detectors import (
    detect_aws_access_key_id,
    detect_aws_secret_key,
    detect_azure_connection_string,
    detect_azure_sas_token,
    detect_basic_auth,
    detect_bearer,
    detect_cidr,
    detect_credit_card,
    detect_database_url,
    detect_email,
    detect_gcp_api_key,
    detect_github_token,
    detect_iban,
    detect_ipv4,
    detect_ipv6,
    detect_jwt,
    detect_kv_secret,
    detect_mac_address,
    detect_openai_api_key,
    detect_phone,
    detect_private_key,
    detect_slack_token,
    detect_ssn,
    detect_stripe_key,
    detect_uuid,
)

Match = tuple[int, int, str, str]
Detector = Callable[[str], Iterable[Match]]


def secret_fixture(*parts: str) -> str:
    return "".join(parts)


def matched_texts(detector: Detector, text: str) -> list[str]:
    return [match[3] for match in detector(text)]


class TestIPv4Detector:
    def test_matches_valid_ipv4_addresses(self) -> None:
        assert matched_texts(detect_ipv4, "src=10.0.0.7 dst=192.168.1.25") == [
            "10.0.0.7",
            "192.168.1.25",
        ]

    def test_rejects_out_of_range_values(self) -> None:
        assert matched_texts(detect_ipv4, "bad=999.10.10.10 and 256.1.1.1") == []


class TestIPv6Detector:
    def test_matches_canonical_and_compressed_ipv6(self) -> None:
        text = "canonical=2001:0db8:85a3:0000:0000:8a2e:0370:7334 compressed=2001:db8::1"
        assert matched_texts(detect_ipv6, text) == [
            "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
            "2001:db8::1",
        ]

    def test_rejects_malformed_ipv6(self) -> None:
        assert matched_texts(detect_ipv6, "broken=2001:::1 and 2001:db8::12345") == []


class TestEmailDetector:
    def test_matches_practical_email_addresses(self) -> None:
        text = "owner=alice.smith+alerts@example.co.uk"
        assert matched_texts(detect_email, text) == ["alice.smith+alerts@example.co.uk"]

    def test_rejects_invalid_email_shapes(self) -> None:
        assert matched_texts(detect_email, "bad=alice@@example.com and alice@example") == []


class TestCreditCardDetector:
    def test_matches_luhn_valid_cards(self) -> None:
        text = "visa=4111 1111 1111 1111 amex=378282246310005"
        assert matched_texts(detect_credit_card, text) == [
            "4111 1111 1111 1111",
            "378282246310005",
        ]

    def test_rejects_luhn_invalid_candidates(self) -> None:
        assert matched_texts(detect_credit_card, "bad=4111 1111 1111 1112") == []

    def test_rejects_short_digit_runs(self) -> None:
        assert matched_texts(detect_credit_card, "bad=1234-5678-9012") == []


class TestSSNDetector:
    def test_matches_valid_ssns(self) -> None:
        assert matched_texts(detect_ssn, "ssn=123-45-6789") == ["123-45-6789"]

    @pytest.mark.parametrize(
        "value",
        ["000-12-3456", "666-12-3456", "900-12-3456", "123-00-4567", "123-45-0000"],
    )
    def test_rejects_invalid_ranges(self, value: str) -> None:
        assert matched_texts(detect_ssn, f"bad={value}") == []


class TestAwsAccessKeyIdDetector:
    def test_matches_access_key_ids(self) -> None:
        assert matched_texts(
            detect_aws_access_key_id,
            "key=AKIAIOSFODNN7EXAMPLE another=ASIA1234567890ABCDEF",
        ) == ["AKIAIOSFODNN7EXAMPLE", "ASIA1234567890ABCDEF"]

    def test_rejects_wrong_length_or_case(self) -> None:
        assert (
            matched_texts(
                detect_aws_access_key_id,
                "bad=akiaIOSFODNN7EXAMPLE and AKIA1234",
            )
            == []
        )


class TestAwsSecretKeyDetector:
    def test_matches_40_character_base64ish_secrets(self) -> None:
        token = secret_fixture("wJalrXUtnFEMI", "/K7MDENG/bPxRfiCY", "EXAMPLEKEY")
        text = f"secret={token}"
        assert matched_texts(detect_aws_secret_key, text) == [token]

    def test_rejects_invalid_length_or_characters(self) -> None:
        assert matched_texts(detect_aws_secret_key, "bad=shortsecret and abc:def") == []


class TestGitHubTokenDetector:
    def test_matches_github_tokens(self) -> None:
        token = secret_fixture("ghp", "_", "abcdefghijklmnopqrstuvwxyzABCD1234567890")
        text = f"token={token}"
        assert matched_texts(detect_github_token, text) == [token]

    def test_matches_fine_grained_github_tokens(self) -> None:
        token = secret_fixture("github", "_pat_", "11AAAAAAA0abcdefghijklmnopqrstuvwxyz_1234567890")
        text = f"token={token}"
        assert matched_texts(detect_github_token, text) == [token]

    def test_rejects_short_tokens(self) -> None:
        assert matched_texts(detect_github_token, "bad=ghp_short") == []


class TestOpenAiApiKeyDetector:
    def test_matches_project_and_legacy_key_shapes(self) -> None:
        project_key = secret_fixture("sk", "-proj-", "abcdefghijklmnopqrstuvwxyz_123456")
        legacy_key = secret_fixture("sk", "-", "abcdefghijklmnopqrstuvwxyz123456")
        text = f"project={project_key} legacy={legacy_key}"
        assert matched_texts(detect_openai_api_key, text) == [
            project_key,
            legacy_key,
        ]

    def test_rejects_short_keys(self) -> None:
        assert matched_texts(detect_openai_api_key, "bad=sk-short") == []


class TestSlackTokenDetector:
    def test_matches_common_slack_token_shapes(self) -> None:
        token = secret_fixture("xox", "b-", "123456789012-abcdefghijkl")
        text = f"bot={token} app=xapp-not-a-token"
        assert matched_texts(detect_slack_token, text) == [token]


class TestStripeKeyDetector:
    def test_matches_secret_and_restricted_keys(self) -> None:
        secret_key = secret_fixture("sk", "_live_", "abcdefghijklmnopqrstuvwxyz")
        restricted_key = secret_fixture("rk", "_test_", "1234567890abcdef")
        text = f"stripe={secret_key} rk={restricted_key}"
        assert matched_texts(detect_stripe_key, text) == [
            secret_key,
            restricted_key,
        ]


class TestDatabaseUrlDetector:
    def test_matches_credential_bearing_database_urls(self) -> None:
        url = secret_fixture(
            "postgresql://user:",
            "p%40ss",
            "@example.com:5432/app?sslmode=require",
        )
        text = f"db={url}"
        assert matched_texts(detect_database_url, text) == [url]

    def test_rejects_urls_without_credentials(self) -> None:
        assert matched_texts(detect_database_url, "db=postgresql://example.com/app") == []


class TestPrivateKeyDetector:
    def test_matches_single_line_private_key_blocks(self) -> None:
        key = secret_fixture(
            "-----BEGIN ",
            "PRIVATE KEY-----",
            "abc123",
            "-----END PRIVATE KEY-----",
        )
        text = f"key={key}"
        assert matched_texts(detect_private_key, text) == [key]


class TestJwtDetector:
    def test_matches_jwts(self) -> None:
        text = "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.signature_123"
        assert matched_texts(detect_jwt, text) == [
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.signature_123"
        ]

    def test_rejects_non_jwt_triplets(self) -> None:
        assert matched_texts(detect_jwt, "bad=abc.def.ghi") == []


class TestBearerDetector:
    def test_matches_authorization_bearer_headers(self) -> None:
        text = "Authorization: Bearer abc.DEF-123_~+/="
        assert matched_texts(detect_bearer, text) == ["abc.DEF-123_~+/="]

    def test_rejects_non_bearer_authorization_headers(self) -> None:
        assert matched_texts(detect_bearer, "Authorization: Token abc123") == []


class TestBasicAuthDetector:
    def test_matches_authorization_basic_headers(self) -> None:
        text = "authorization: basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        assert matched_texts(detect_basic_auth, text) == ["QWxhZGRpbjpvcGVuIHNlc2FtZQ=="]

    def test_rejects_invalid_basic_payloads(self) -> None:
        assert matched_texts(detect_basic_auth, "Authorization: Basic not*base64") == []


class TestPhoneDetector:
    def test_matches_phone_numbers(self) -> None:
        text = "call +1 (415) 555-2671 or 415-555-2671"
        assert matched_texts(detect_phone, text) == ["+1 (415) 555-2671", "415-555-2671"]

    def test_rejects_too_short_number_shapes(self) -> None:
        assert matched_texts(detect_phone, "bad=12345 or 12-34-56") == []


class TestGcpApiKeyDetector:
    def test_matches_valid_gcp_api_keys(self) -> None:
        key = secret_fixture("AIzaSy", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p67")
        text = f"key={key}"
        assert matched_texts(detect_gcp_api_key, text) == [key]

    def test_rejects_invalid_gcp_api_key_shapes(self) -> None:
        assert (
            matched_texts(
                detect_gcp_api_key, "bad=AIzaSyShort and BIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p"
            )
            == []
        )


class TestMacAddressDetector:
    def test_matches_colon_and_hyphen_mac_addresses(self) -> None:
        text = "mac1=00:1A:2B:3C:4D:5E mac2=00-1a-2b-3c-4d-5e"
        assert matched_texts(detect_mac_address, text) == [
            "00:1A:2B:3C:4D:5E",
            "00-1a-2b-3c-4d-5e",
        ]

    def test_rejects_malformed_mac_addresses(self) -> None:
        assert matched_texts(detect_mac_address, "bad=00:1A:2B:3C:4D and 001A2B3C4D5E") == []


class TestUuidDetector:
    def test_matches_valid_uuids(self) -> None:
        uuid_str = "123e4567-e89b-12d3-a456-426614174000"
        text = f"uuid={uuid_str}"
        assert matched_texts(detect_uuid, text) == [uuid_str]

    def test_rejects_invalid_uuids(self) -> None:
        assert matched_texts(detect_uuid, "bad=123e4567-e89b-62d3-a456-426614174000") == []


class TestIbanDetector:
    def test_matches_valid_iban_shapes(self) -> None:
        text = "iban1=DE89370400440532013000 iban2=GB31BARC20040112345678"
        assert matched_texts(detect_iban, text) == [
            "DE89370400440532013000",
            "GB31BARC20040112345678",
        ]

    def test_rejects_invalid_iban_shapes(self) -> None:
        assert matched_texts(detect_iban, "bad=DE89370400") == []


class TestKvSecretDetector:
    def test_matches_key_value_secrets(self) -> None:
        text = 'password=supersecret api_key: "abc123xyz" Access_Token = my-token-value'
        assert matched_texts(detect_kv_secret, text) == [
            "supersecret",
            "abc123xyz",
            "my-token-value",
        ]

    def test_rejects_non_secret_keys(self) -> None:
        assert matched_texts(detect_kv_secret, "user=john_doe status=ok") == []


class TestCidrDetector:
    def test_matches_valid_cidr_ranges(self) -> None:
        text = "subnet=10.0.0.0/8 host=192.168.1.0/24 link=10.0.0.1/32"
        assert matched_texts(detect_cidr, text) == [
            "10.0.0.0/8",
            "192.168.1.0/24",
            "10.0.0.1/32",
        ]

    def test_rejects_invalid_cidr_ranges(self) -> None:
        assert matched_texts(detect_cidr, "bad=999.0.0.0/24 and 10.0.0.0/33") == []


class TestAzureConnectionStringDetector:
    def test_matches_azure_connection_strings(self) -> None:
        conn = "DefaultEndpointsProtocol=https;AccountName=myaccount;AccountKey=abc123DEF456=="
        text = f"azure={conn}"
        assert matched_texts(detect_azure_connection_string, text) == [conn]

    def test_rejects_invalid_connection_strings(self) -> None:
        assert (
            matched_texts(
                detect_azure_connection_string,
                "bad=DefaultEndpointsProtocol=https;AccountName=myaccount",
            )
            == []
        )


class TestAzureSasTokenDetector:
    def test_matches_azure_sas_tokens(self) -> None:
        sas1 = "?sv=2020-08-04&ss=b&srt=c&sp=rwdlacu&se=2022-09-01T00:00:00Z&st=2022-08-01T00:00:00Z&spr=https&sig=abcdef123456"
        sas2 = "sv=2021-06-08&sig=M32%2Babc"
        text = f"url=https://storage.blob.core.windows.net/c{sas1} token={sas2}"
        assert matched_texts(detect_azure_sas_token, text) == [sas1, sas2]

    def test_rejects_invalid_sas_tokens(self) -> None:
        assert matched_texts(detect_azure_sas_token, "bad=sv=202-08-04") == []
