"""
Tests for how real LDAP connections are opened: certificates are checked, and
StartTLS happens before the bind rather than after it.

ldap3's Server and Connection are replaced with recorders, so no directory is
needed and nothing goes over the network.

Run with:  python -m unittest test_ldap_connection -v
"""

import os
import ssl
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("LDAP_MOCK", "1")

import ldap3  # noqa: E402

import ldap_client  # noqa: E402


class Recorded:
    """Stands in for ldap3's Server and Connection, keeping what they were given."""

    def __init__(self):
        self.servers, self.connections = [], []

    def server(self, uri, **kwargs):
        self.servers.append({"uri": uri, **kwargs})
        return ("server", len(self.servers) - 1)

    def connection(self, server, **kwargs):
        conn = mock.MagicMock(name="Connection")
        self.connections.append({"server": server, **kwargs, "conn": conn})
        return conn


class Base(unittest.TestCase):
    def setUp(self):
        self.rec = Recorded()
        patches = [
            mock.patch.object(ldap3, "Server", side_effect=self.rec.server),
            mock.patch.object(ldap3, "Connection", side_effect=self.rec.connection),
            mock.patch.dict(os.environ, {"LDAP_URL": "ldaps://ldap.example.com",
                                         "LDAP_BIND_DN": "cn=reader",
                                         "LDAP_BIND_PASSWORD": "pw",
                                         "GROUPTHINK_BIND_SERVER": "server-pw"}),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def registered(self, **overrides):
        server = {"uri": "ldap://ldap.example.com", "bind_dn": "cn=app",
                  "bind_password_env": "GROUPTHINK_BIND_SERVER", "start_tls": False}
        server.update(overrides)
        return ldap_client._connection_for(server)


class TestCertificatesAreChecked(Base):
    def test_env_configured_connection_requires_a_valid_certificate(self):
        ldap_client._get_real_connection()
        tls = self.rec.servers[0]["tls"]
        self.assertEqual(tls.validate, ssl.CERT_REQUIRED)

    def test_registered_server_requires_a_valid_certificate(self):
        self.registered(uri="ldaps://ldap.example.com")
        self.assertEqual(self.rec.servers[0]["tls"].validate, ssl.CERT_REQUIRED)

    def test_starttls_server_requires_a_valid_certificate(self):
        self.registered(start_tls=True)
        self.assertEqual(self.rec.servers[0]["tls"].validate, ssl.CERT_REQUIRED)

    def test_private_ca_bundle_is_used_when_named(self):
        with tempfile.NamedTemporaryFile(suffix=".pem") as bundle:
            with mock.patch.dict(os.environ, {"LDAP_CA_CERTS": bundle.name}):
                self.registered()
            self.assertEqual(self.rec.servers[0]["tls"].ca_certs_file, bundle.name)

    def test_no_ca_bundle_means_the_system_store(self):
        with mock.patch.dict(os.environ, {"LDAP_CA_CERTS": ""}):
            self.registered()
        self.assertIsNone(self.rec.servers[0]["tls"].ca_certs_file)


class TestStartTlsBeforeBind(Base):
    def test_starttls_is_negotiated_before_the_bind(self):
        conn = self.registered(start_tls=True)
        self.assertEqual(self.rec.connections[0]["auto_bind"], ldap3.AUTO_BIND_TLS_BEFORE_BIND)
        # Not bolted on afterwards, which is where the password would already
        # have gone out in clear.
        conn.start_tls.assert_not_called()

    def test_no_starttls_when_not_asked_for(self):
        self.registered(start_tls=False)
        self.assertEqual(self.rec.connections[0]["auto_bind"], ldap3.AUTO_BIND_NO_TLS)

    def test_credentials_come_from_the_named_variable(self):
        self.registered(start_tls=True)
        made = self.rec.connections[0]
        self.assertEqual(made["user"], "cn=app")
        self.assertEqual(made["password"], "server-pw")


if __name__ == "__main__":
    unittest.main()
