import base64
import json
import os
import sys
import urllib.parse
from contextlib import contextmanager
from unittest.mock import MagicMock

import boto3
import pytest
from cryptography import exceptions as crypto_exceptions
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding
from mock import patch
from moto import mock_aws

from app import config_provider
from storage import CloudFlareS3Storage, CloudFrontedS3Storage, StorageContext
from test.fixtures import *
from util.ipresolver import IPResolver

_TEST_CONTENT = os.urandom(1024)
_TEST_BUCKET = "somebucket"
_TEST_REGION = "us-east-1"
_TEST_USER = "someuser"
_TEST_PASSWORD = "somepassword"
_TEST_PATH = "some/cool/path"
_TEST_REPO = "somerepo"


@pytest.fixture(params=[True, False])
def ipranges_populated(request):
    return request.param


@pytest.fixture()
def test_empty_ip_range_cache(empty_range_data):
    sync_token = empty_range_data["syncToken"]
    all_amazon = IPResolver._parse_amazon_ranges(empty_range_data)
    return {
        "sync_token": sync_token,
        "all_amazon": all_amazon,
    }


@pytest.fixture()
def empty_range_data():
    return {
        "syncToken": 123456789,
        "prefixes": [],
    }


@mock_aws
def test_direct_download(
    test_aws_ip,
    test_empty_ip_range_cache,
    test_ip_range_cache,
    aws_ip_range_data,
    ipranges_populated,
    mock_ipresolver,
):
    ipresolver = mock_ipresolver
    if ipranges_populated:
        ipresolver.sync_token = test_ip_range_cache["sync_token"]
        ipresolver.amazon_ranges = test_ip_range_cache["all_amazon"]
    else:
        ipresolver.sync_token = test_empty_ip_range_cache["sync_token"]
        ipresolver.amazon_ranges = test_empty_ip_range_cache["all_amazon"]

    if ipranges_populated:
        context = StorageContext("nyc", None, config_provider, ipresolver)

        # Create a test bucket and put some test content.
        boto3.client("s3").create_bucket(Bucket=_TEST_BUCKET)

        engine = CloudFrontedS3Storage(
            context,
            "cloudfrontdomain",
            "keyid",
            "test/data/test.pem",
            "some/path",
            _TEST_BUCKET,
            _TEST_REGION,
            None,
            _TEST_USER,
            _TEST_PASSWORD,
        )
        engine.put_content(_TEST_PATH, _TEST_CONTENT)
        assert engine.exists(_TEST_PATH)

        # Request a direct download URL for a request from a known AWS IP but not in the same region, returned CloudFront URL.
        assert "cloudfrontdomain" in engine.get_direct_download_url(_TEST_PATH, test_aws_ip)

        # Request a direct download URL for a request from a known AWS IP and in the same region, returned S3 URL.
        # with initializing the boto library through super on a region we shall never have a return of s3.amazonaws.com
        assert f"s3.{_TEST_REGION}.amazonaws.com" in engine.get_direct_download_url(
            _TEST_PATH, "4.0.0.2"
        )

        if ipranges_populated:
            # Request a direct download URL for a request from a non-AWS IP, and ensure we are returned a CloudFront URL.
            assert "cloudfrontdomain" in engine.get_direct_download_url(_TEST_PATH, "1.2.3.4")
        else:
            # Request a direct download URL for a request from a non-AWS IP, but since IP Ranges isn't populated, we still
            # get back an S3 URL.
            # with initializing the boto library through super on a region we shall never have a return of s3.amazonaws.com
            assert f"s3.{_TEST_REGION}.amazonaws.com" in engine.get_direct_download_url(
                _TEST_PATH, "1.2.3.4"
            )

        engine = CloudFrontedS3Storage(
            context,
            "defaultdomain",
            "keyid",
            "test/data/test.pem",
            "some/path",
            _TEST_BUCKET,
            _TEST_REGION,
            {"testnamespace": "overridedomain"},
            _TEST_USER,
            _TEST_PASSWORD,
        )

        engine.put_content(_TEST_PATH, _TEST_CONTENT)
        assert engine.exists(_TEST_PATH)

        # Request a direct download URL for a request from a known AWS IP but not in the same region, returned CloudFront URL.
        assert "overridedomain" in engine.get_direct_download_url(
            _TEST_PATH, test_aws_ip, namespace="testnamespace"
        )

        assert "defaultdomain" in engine.get_direct_download_url(
            _TEST_PATH, test_aws_ip, namespace="defaultnamespace"
        )

        # Request a direct download URL for a request from a known AWS IP and in the same region, returned S3 URL.
        # with initializing the boto library through super on a region we shall never have a return of s3.amazonaws.com
        assert f"s3.{_TEST_REGION}.amazonaws.com" in engine.get_direct_download_url(
            _TEST_PATH, "4.0.0.2", namespace="testnamespace"
        )

        if ipranges_populated:
            # Request a direct download URL for a request from a non-AWS IP, and ensure we are returned a CloudFront URL.
            assert "overridedomain" in engine.get_direct_download_url(
                _TEST_PATH, "1.2.3.4", namespace="testnamespace"
            )
        else:
            # Request a direct download URL for a request from a non-AWS IP, but since IP Ranges isn't populated, we still
            # get back an S3 URL.
            # with initializing the boto library through super on a region we shall never have a return of s3.amazonaws.com
            assert f"s3.{_TEST_REGION}.amazonaws.com" in engine.get_direct_download_url(
                _TEST_PATH, "1.2.3.4", namespace="testnamespace"
            )


@mock_aws
def test_direct_download_no_ip(mock_ipresolver):
    ipresolver = mock_ipresolver
    context = StorageContext("nyc", None, config_provider, ipresolver)

    # Create a test bucket and put some test content.
    boto3.client("s3").create_bucket(Bucket=_TEST_BUCKET)

    engine = CloudFrontedS3Storage(
        context,
        "cloudfrontdomain",
        "keyid",
        "test/data/test.pem",
        "some/path",
        _TEST_BUCKET,
        _TEST_REGION,
        None,
        _TEST_USER,
        _TEST_PASSWORD,
    )
    engine.put_content(_TEST_PATH, _TEST_CONTENT)
    assert engine.exists(_TEST_PATH)
    # with initializing the boto library through super on a region we shall never have a return of s3.amazonaws.com
    assert f"s3.{_TEST_REGION}.amazonaws.com" in engine.get_direct_download_url(_TEST_PATH)


@mock_aws
def test_direct_download_with_username(mock_ipresolver):
    ipresolver = mock_ipresolver
    context = StorageContext("nyc", None, config_provider, ipresolver)

    # Create a test bucket and put some test content.
    boto3.client("s3").create_bucket(Bucket=_TEST_BUCKET)

    engine = CloudFrontedS3Storage(
        context,
        "cloudfrontdomain",
        "keyid",
        "test/data/test.pem",
        "some/path",
        _TEST_BUCKET,
        _TEST_REGION,
        None,
        _TEST_USER,
        _TEST_PASSWORD,
    )
    engine.put_content(_TEST_PATH, _TEST_CONTENT)
    assert engine.exists(_TEST_PATH)
    url = engine.get_direct_download_url(_TEST_PATH, request_ip="1.2.3.4", username=_TEST_USER)
    assert f"username={_TEST_USER}" in url


@mock_aws
def test_direct_download_with_repo_name(mock_ipresolver):
    ipresolver = mock_ipresolver
    context = StorageContext("nyc", None, config_provider, ipresolver)

    # Create a test bucket and put some test content.
    boto3.client("s3").create_bucket(Bucket=_TEST_BUCKET)

    engine = CloudFrontedS3Storage(
        context,
        "cloudfrontdomain",
        "keyid",
        "test/data/test.pem",
        "some/path",
        _TEST_BUCKET,
        _TEST_REGION,
        None,
        _TEST_USER,
        _TEST_PASSWORD,
    )
    engine.put_content(_TEST_PATH, _TEST_CONTENT)
    assert engine.exists(_TEST_PATH)
    url = engine.get_direct_download_url(_TEST_PATH, request_ip="1.2.3.4", repo_name=_TEST_REPO)
    assert f"repo_name={_TEST_REPO}" in url


@mock_aws
def test_direct_download_cdn_specific(ipranges_populated, test_ip_range_cache, mock_ipresolver):
    ipresolver = mock_ipresolver
    if ipranges_populated:
        ipresolver.sync_token = test_ip_range_cache["sync_token"]
        ipresolver.amazon_ranges = test_ip_range_cache["all_amazon"]
        context = StorageContext("nyc", None, config_provider, ipresolver)

        # Create a test bucket and put some test content.
        boto3.client("s3").create_bucket(Bucket=_TEST_BUCKET)

        engine = CloudFlareS3Storage(
            context,
            "cloudflare-domain",
            "test/data/test.pem",
            "some/path",
            _TEST_BUCKET,
            _TEST_REGION,
            None,
        )

        engine.put_content(_TEST_PATH, _TEST_CONTENT)
        assert engine.exists(_TEST_PATH)
        assert "amazonaws.com" in engine.get_direct_download_url(
            _TEST_PATH, request_ip="4.0.0.2", cdn_specific=False
        )
        assert "cloudflare-domain" in engine.get_direct_download_url(
            _TEST_PATH, request_ip="4.0.0.2", cdn_specific=True
        )


@mock_aws
def test_direct_download_regions(
    mock_ipresolver,
):
    ipresolver = mock_ipresolver
    context = StorageContext("nyc", None, config_provider, ipresolver)
    # Create a test bucket and put some test content.
    boto3.client("s3").create_bucket(Bucket="bucket")
    for region_name in boto3.Session("s3").get_available_regions("s3"):
        engine = CloudFlareS3Storage(
            context,
            "cloudflare-domain",
            "test/data/test.pem",
            "some/path",
            "bucket",
            region_name,
            None,
        )
        presign = engine.get_direct_download_url(
            "some/path", request_ip="4.0.0.2", cdn_specific=False
        )
        parsed = urllib.parse.urlparse(presign)
        region = urllib.parse.unquote(parsed.query.split("&")[1]).split("/")[2]
        assert region == region_name


def _make_engine(mock_ipresolver, **kwargs):
    context = StorageContext("nyc", None, config_provider, mock_ipresolver)
    boto3.client("s3").create_bucket(Bucket=_TEST_BUCKET)
    engine = CloudFrontedS3Storage(
        context,
        "cloudfrontdomain",
        "keyid",
        "test/data/test.pem",
        "some/path",
        _TEST_BUCKET,
        _TEST_REGION,
        None,
        _TEST_USER,
        _TEST_PASSWORD,
        **kwargs,
    )
    engine.put_content(_TEST_PATH, _TEST_CONTENT)
    return engine


def _use_private_key(engine, key):
    """Swaps the CloudFront private key and drops the cached signers."""
    engine.cloudfront_privatekey = key
    engine._get_url_signer.cache_clear()
    engine._get_cloudfront_signer.cache_clear()


def _parse_signed_url(url):
    """
    Returns (resource, params, signature, policy) for a canned-policy CloudFront URL, where
    `policy` is the exact string CloudFront hashes and verifies the signature against.
    """
    resource, _, tail = (
        url.rpartition("&Expires=") if "&Expires=" in url else url.partition("?Expires=")
    )
    params = dict(p.split("=", 1) for p in ("Expires=" + tail).split("&"))
    signature = base64.b64decode(
        params["Signature"].replace("-", "+").replace("_", "=").replace("~", "/")
    )
    policy = json.dumps(
        {
            "Statement": [
                {
                    "Resource": resource,
                    "Condition": {"DateLessThan": {"AWS:EpochTime": int(params["Expires"])}},
                }
            ]
        },
        separators=(",", ":"),
    )
    return resource, params, signature, policy


@mock_aws
def test_signed_url_declares_sha256(mock_ipresolver):
    engine = _make_engine(mock_ipresolver)

    url = engine.get_direct_download_url(_TEST_PATH, request_ip="1.2.3.4")

    query = urllib.parse.urlparse(url).query
    assert query.split("&")[-1] == "Hash-Algorithm=SHA256"
    assert "Hash-Algorithm=SHA1" not in url
    assert "Key-Pair-Id=keyid" in url


@mock_aws
def test_signed_url_signature_verifies_with_sha256(mock_ipresolver):
    engine = _make_engine(mock_ipresolver)

    url = engine.get_direct_download_url(
        _TEST_PATH, request_ip="1.2.3.4", username=_TEST_USER, repo_name=_TEST_REPO
    )

    resource, _, signature, policy = _parse_signed_url(url)
    assert f"username={_TEST_USER}" in resource
    public_key = engine.cloudfront_privatekey.public_key()

    # Verifies as RSA PKCS#1 v1.5 over SHA-256 ...
    public_key.verify(signature, policy.encode(), padding.PKCS1v15(), hashes.SHA256())
    # ... and no longer as SHA-1.
    with pytest.raises(crypto_exceptions.InvalidSignature):
        public_key.verify(signature, policy.encode(), padding.PKCS1v15(), hashes.SHA1())


@mock_aws
def test_signing_never_uses_sha1(mock_ipresolver):
    engine = _make_engine(mock_ipresolver)
    real_key = engine.cloudfront_privatekey
    spy = MagicMock(spec=type(real_key), wraps=real_key)
    _use_private_key(engine, spy)

    engine.get_direct_download_url(_TEST_PATH, request_ip="1.2.3.4")

    # One call is the start-up probe, one signs the URL.
    used = [type(c.args[-1]) for c in spy.sign.call_args_list]
    assert used == [hashes.SHA256, hashes.SHA256]


@mock_aws
def test_signing_works_when_crypto_policy_blocks_sha1(mock_ipresolver):
    """A system crypto policy that rejects SHA-1 (e.g. RHEL 9) must not matter, and the
    pure-Python rsa fallback, which bypassed that policy, must not be needed."""
    engine = _make_engine(mock_ipresolver)
    real_key = engine.cloudfront_privatekey

    def sign(data, padding_, algorithm):
        if isinstance(algorithm, hashes.SHA1):
            raise crypto_exceptions.UnsupportedAlgorithm("SHA1 blocked by crypto policy")
        return real_key.sign(data, padding_, algorithm)

    key = MagicMock(spec=type(real_key), wraps=real_key)
    key.sign.side_effect = sign
    _use_private_key(engine, key)

    with patch.dict(sys.modules, {"rsa": None}):  # `import rsa` raises ImportError
        url = engine.get_direct_download_url(_TEST_PATH, request_ip="1.2.3.4")

    _, _, signature, policy = _parse_signed_url(url)
    real_key.public_key().verify(signature, policy.encode(), padding.PKCS1v15(), hashes.SHA256())


@mock_aws
def test_signed_url_with_ecdsa_key(mock_ipresolver):
    engine = _make_engine(mock_ipresolver)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    _use_private_key(engine, ec_key)

    url = engine.get_direct_download_url(_TEST_PATH, request_ip="1.2.3.4")

    assert urllib.parse.urlparse(url).query.split("&")[-1] == "Hash-Algorithm=SHA256"
    _, _, signature, policy = _parse_signed_url(url)
    ec_key.public_key().verify(signature, policy.encode(), ec.ECDSA(hashes.SHA256()))


@mock_aws
def test_signed_url_rejects_unsupported_key_curve(mock_ipresolver):
    engine = _make_engine(mock_ipresolver)
    _use_private_key(engine, ec.generate_private_key(ec.SECP384R1()))

    with pytest.raises(ValueError, match="P-256"):
        engine.get_direct_download_url(_TEST_PATH, request_ip="1.2.3.4")


@mock_aws
def test_sha1_option_signs_with_sha1_and_omits_hash_algorithm(mock_ipresolver):
    """Legacy account-level CloudFront key pairs are not documented to accept SHA-256, so an admin
    can opt back to SHA-1 with `cloudfront_hash_algorithm: SHA1`. CloudFront assumes SHA-1 when
    the Hash-Algorithm parameter is absent."""
    engine = _make_engine(mock_ipresolver, cloudfront_hash_algorithm="SHA1")

    url = engine.get_direct_download_url(_TEST_PATH, request_ip="1.2.3.4")

    assert "Hash-Algorithm" not in url
    _, _, signature, policy = _parse_signed_url(url)
    public_key = engine.cloudfront_privatekey.public_key()
    public_key.verify(signature, policy.encode(), padding.PKCS1v15(), hashes.SHA1())
    with pytest.raises(crypto_exceptions.InvalidSignature):
        public_key.verify(signature, policy.encode(), padding.PKCS1v15(), hashes.SHA256())


def _key_blocking(real_key, blocked):
    """Wraps `real_key` so `sign` raises like OpenSSL does when the system crypto policy (RHEL 9)
    rejects one of the hashes in `blocked`."""

    def sign(data, padding_, algorithm):
        if isinstance(algorithm, tuple(blocked)):
            raise crypto_exceptions.UnsupportedAlgorithm("blocked by crypto policy")
        return real_key.sign(data, padding_, algorithm)

    key = MagicMock(spec=type(real_key), wraps=real_key)
    key.sign.side_effect = sign
    return key


@mock_aws
def test_sha1_option_with_rsa_falls_back_when_crypto_policy_blocks_sha1(mock_ipresolver):
    """RHEL 9 blocks SHA-1 RSA signing in OpenSSL, which is why PROJQUAY-10609 added the pure-Python
    rsa fallback. The SHA1 opt-out must keep working there."""
    import rsa as rsa_lib

    real_key = _make_engine(mock_ipresolver).cloudfront_privatekey
    blocked = _key_blocking(real_key, [hashes.SHA1])

    with patch.object(CloudFrontedS3Storage, "_load_private_key", return_value=blocked):
        with patch("rsa.sign", wraps=rsa_lib.sign) as rsa_sign:
            engine = _make_engine(mock_ipresolver, cloudfront_hash_algorithm="SHA1")
            url = engine.get_direct_download_url(_TEST_PATH, request_ip="1.2.3.4")

    assert rsa_sign.call_count >= 1
    assert rsa_sign.call_args.args[2] == "SHA-1"
    assert "Hash-Algorithm" not in url
    _, _, signature, policy = _parse_signed_url(url)
    real_key.public_key().verify(signature, policy.encode(), padding.PKCS1v15(), hashes.SHA1())


@mock_aws
def test_sha1_option_with_rsa_uses_openssl_when_sha1_is_allowed(mock_ipresolver):
    import rsa as rsa_lib

    with patch("rsa.sign", wraps=rsa_lib.sign) as rsa_sign:
        engine = _make_engine(mock_ipresolver, cloudfront_hash_algorithm="SHA1")
        engine.get_direct_download_url(_TEST_PATH, request_ip="1.2.3.4")

    rsa_sign.assert_not_called()


@mock_aws
def test_sha256_never_uses_the_rsa_fallback(mock_ipresolver):
    import rsa as rsa_lib

    with patch("rsa.sign", wraps=rsa_lib.sign) as rsa_sign:
        engine = _make_engine(mock_ipresolver)
        engine.get_direct_download_url(_TEST_PATH, request_ip="1.2.3.4")

        # Not even when OpenSSL refuses SHA-256: that is an error, not a reason to fall back.
        blocked = _key_blocking(engine.cloudfront_privatekey, [hashes.SHA1, hashes.SHA256])
        with patch.object(CloudFrontedS3Storage, "_load_private_key", return_value=blocked):
            with pytest.raises(ValueError, match="cloudfront_hash_algorithm"):
                _make_engine(mock_ipresolver)

    rsa_sign.assert_not_called()


@mock_aws
def test_sha1_option_with_ecdsa_key_rejected_at_construction(mock_ipresolver):
    """There is no pure-Python ECDSA fallback, so under a SHA-1 block this pairing would fail on
    every download. Reject it at start-up and name the option."""
    ec_key = ec.generate_private_key(ec.SECP256R1())
    with patch.object(CloudFrontedS3Storage, "_load_private_key", return_value=ec_key):
        with pytest.raises(ValueError, match="cloudfront_hash_algorithm.*ECDSA"):
            _make_engine(mock_ipresolver, cloudfront_hash_algorithm="SHA1")


@mock_aws
@pytest.mark.parametrize("hash_algorithm", ["SHA256", "SHA1"])
def test_signing_failure_rejected_at_construction(mock_ipresolver, hash_algorithm):
    """A key that cannot sign must fail when the storage is built, not as a 500 per download."""
    key = MagicMock(spec=type(_make_engine(mock_ipresolver).cloudfront_privatekey))
    key.sign.side_effect = RuntimeError("boom")
    key.private_numbers.side_effect = RuntimeError("boom")

    with patch.object(CloudFrontedS3Storage, "_load_private_key", return_value=key):
        with pytest.raises(ValueError, match="cannot sign.*cloudfront_hash_algorithm"):
            _make_engine(mock_ipresolver, cloudfront_hash_algorithm=hash_algorithm)


@mock_aws
@pytest.mark.parametrize("value", ["sha256", "SHA256", "Sha256"])
def test_sha256_option_is_case_insensitive(mock_ipresolver, value):
    engine = _make_engine(mock_ipresolver, cloudfront_hash_algorithm=value)

    url = engine.get_direct_download_url(_TEST_PATH, request_ip="1.2.3.4")

    assert urllib.parse.urlparse(url).query.split("&")[-1] == "Hash-Algorithm=SHA256"


@mock_aws
@pytest.mark.parametrize("value", ["MD5", "SHA512", "", None])
def test_invalid_hash_algorithm_option_rejected_at_construction(mock_ipresolver, value):
    with pytest.raises(ValueError, match="cloudfront_hash_algorithm"):
        _make_engine(mock_ipresolver, cloudfront_hash_algorithm=value)


@mock_aws
@pytest.mark.parametrize(
    "key_factory",
    [lambda: ec.generate_private_key(ec.SECP384R1()), lambda: ed25519.Ed25519PrivateKey.generate()],
    ids=["ecdsa-p384", "ed25519"],
)
def test_unsupported_key_rejected_at_construction(mock_ipresolver, key_factory):
    """An unusable key must fail when the storage is built (start-up), not as a 500 on every
    blob download."""
    with patch.object(CloudFrontedS3Storage, "_load_private_key", return_value=key_factory()):
        with pytest.raises(ValueError, match="P-256"):
            _make_engine(mock_ipresolver)
