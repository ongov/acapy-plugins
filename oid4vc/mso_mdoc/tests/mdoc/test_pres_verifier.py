"""Tests for the mso_mdoc OID4VP verification parameters."""

from acapy_agent.utils.testing import create_test_profile
from acapy_agent.wallet.did_method import DIDMethods
from acapy_agent.wallet.key_type import KeyTypes

from oid4vc.did_utils import retrieve_or_create_did_jwk
from oid4vc.jwk import DID_JWK
from oid4vc.models.presentation import OID4VPPresentation

from ...mdoc.pres_verifier import _get_oid4vp_verification_params

ENDPOINT = "https://issuer.example"


async def _profile(monkeypatch, oid4vp_endpoint=None):
    monkeypatch.delenv("OID4VCI_ENDPOINT", raising=False)
    if oid4vp_endpoint:
        monkeypatch.setenv("OID4VP_ENDPOINT", oid4vp_endpoint)
    else:
        monkeypatch.delenv("OID4VP_ENDPOINT", raising=False)
    profile = await create_test_profile(
        {
            "plugin_config": {
                "oid4vci": {"host": "localhost", "port": 8020, "endpoint": ENDPOINT}
            }
        }
    )
    did_methods = DIDMethods()
    did_methods.register(DID_JWK)
    profile.context.injector.bind_instance(DIDMethods, did_methods)
    profile.context.injector.bind_instance(KeyTypes, KeyTypes())
    return profile


def _record(client_id=None):
    record = OID4VPPresentation(
        state=OID4VPPresentation.REQUEST_RETRIEVED,
        request_id="req-1",
        nonce="n-1",
        client_id=client_id,
    )
    record._id = "pres-1"
    return record


async def test_uses_client_id_from_request_object(monkeypatch):
    profile = await _profile(monkeypatch)

    nonce, client_id, response_uri = await _get_oid4vp_verification_params(
        profile, _record("x509_san_dns:verifier.example")
    )

    assert (nonce, client_id) == ("n-1", "x509_san_dns:verifier.example")
    assert response_uri == f"{ENDPOINT}/oid4vp/response/pres-1"


async def test_falls_back_to_did_jwk_without_client_id(monkeypatch):
    profile = await _profile(monkeypatch)
    async with profile.session() as session:
        did = (await retrieve_or_create_did_jwk(session)).did

    _, client_id, _ = await _get_oid4vp_verification_params(profile, _record())

    assert client_id == did


async def test_response_uri_uses_oid4vp_endpoint(monkeypatch):
    profile = await _profile(monkeypatch, "https://verifier.example")

    _, _, response_uri = await _get_oid4vp_verification_params(
        profile, _record("did:jwk:x")
    )

    assert response_uri == "https://verifier.example/oid4vp/response/pres-1"
