"""Homologação HTTPS local com servidor de autenticação simulado."""

from datetime import datetime, timedelta, timezone
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from playwright.sync_api import sync_playwright
import requests

from auth_lab.sessoes import COOKIE, PRAZO


class SupabaseFalso(BaseHTTPRequestHandler):
    log_message = lambda *args: None
    renovacoes = 0
    logouts = 0
    logins = 0
    versao = 0
    ativos = set()

    def responder(self, dados, status=200):
        conteudo = json.dumps(dados).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(conteudo)))
        self.end_headers()
        self.wfile.write(conteudo)

    def do_POST(self):
        cls = type(self)
        rota = urlsplit(self.path)
        tamanho = int(self.headers.get("Content-Length", "0"))
        dados = json.loads(self.rfile.read(tamanho) or b"{}")
        if rota.path == "/auth/v1/token":
            grant = parse_qs(rota.query)["grant_type"][0]
            if grant == "password":
                if dados != {"email": "teste@example.invalid", "password": "entrada-ficticia-do-teste"}:
                    return self.responder({}, 401)
                cls.logins += 1
            else:
                anterior = int(dados["refresh_token"].split("-")[-1])
                if anterior not in cls.ativos:
                    return self.responder({}, 400)
                cls.ativos.remove(anterior)
                cls.renovacoes += 1
            cls.versao += 1
            cls.ativos.add(cls.versao)
            return self.responder({"access_token": f"mock-access-{cls.versao}",
                                  "refresh_token": f"mock-refresh-{cls.versao}", "expires_in": 600})
        if rota.path == "/auth/v1/logout":
            token = self.headers.get("Authorization", "").split("-")[-1]
            if token.isdigit() and int(token) in cls.ativos:
                cls.ativos.remove(int(token))
                cls.logouts += 1
                return self.responder({})
            return self.responder({}, 401)
        return self.responder({}, 404)


def tls(pasta):
    chave = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nome = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "127.0.0.1")])
    agora = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(nome).issuer_name(nome)
            .public_key(chave.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(agora - timedelta(minutes=1)).not_valid_after(agora + timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), critical=False)
            .sign(chave, hashes.SHA256()))
    (pasta / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (pasta / "key.pem").write_bytes(chave.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def abrir_painel(page):
    page.get_by_role("heading", name="Sessão ativa").wait_for(timeout=15000)
    page.get_by_text("Amostra A", exact=True).wait_for()


def testar_navegador(p, origem, pasta, db, dispositivo):
    perfil = pasta / ("mobile" if dispositivo else "desktop")
    opcoes = dict(dispositivo or {}, ignore_https_errors=True,
                  args=["--ignore-certificate-errors"])
    opcoes.pop("default_browser_type", None)
    ctx = p.chromium.launch_persistent_context(str(perfil), **opcoes)
    try:
        page = ctx.pages[0]
        page.goto(origem)
        page.get_by_label("E-mail").fill("teste@example.invalid")
        page.get_by_label("Senha").fill("entrada-ficticia-do-teste")
        with page.expect_response(lambda r: r.url == origem + "/auth/login" and r.request.method == "POST") as post:
            page.get_by_role("button", name="Entrar", exact=True).click()
        assert post.value.status == 303, (post.value.status, post.value.text()[:160])
        h = post.value.header_value("set-cookie").lower()
        assert all(p in h for p in ("httponly", "secure", "samesite=strict", f"max-age={PRAZO}", "path=/"))
        cookie, = [c for c in ctx.cookies() if c["name"] == COOKIE]
        assert not any(value in h for value in ("mock-access", "mock-refresh", "senha-ficticia"))
        abrir_painel(page)
        assert COOKIE not in page.evaluate("document.cookie")
        assert not any(
            "mock-access" in v or "mock-refresh" in v or "senha-ficticia" in v
            for v in page.evaluate("Object.values(localStorage).concat(Object.values(sessionStorage))")
        )
        agora = SupabaseFalso.logins
        page.reload()
        abrir_painel(page)
    finally:
        ctx.close()

    ctx = p.chromium.launch_persistent_context(str(perfil), **opcoes)
    try:
        page = ctx.pages[0]
        page.goto(origem)
        abrir_painel(page)
        assert SupabaseFalso.logins == agora
        anterior = SupabaseFalso.renovacoes
        with closing(sqlite3.connect(db)) as banco, banco:
            banco.execute("UPDATE sessions SET token_expira=1")
        page.reload()
        abrir_painel(page)
        assert SupabaseFalso.renovacoes == anterior + 1
        assert requests.post(origem + "/auth/logout", headers={"Origin": "https://outro.invalid"},
                             cookies={COOKIE: cookie["value"]}, verify=pasta / "cert.pem").status_code == 403
        encerramentos = SupabaseFalso.logouts
        page.get_by_role("button", name="Sair", exact=True).click()
        page.get_by_label("E-mail").wait_for()
        assert SupabaseFalso.logouts == encerramentos + 1
        assert not any(c["name"] == COOKIE for c in ctx.cookies())
        ctx.add_cookies([cookie])
        page.goto(origem)
        page.get_by_label("E-mail").wait_for()
        assert "mock-access" not in page.url and "mock-refresh" not in page.url
    finally:
        ctx.close()


def main():
    with TemporaryDirectory() as temp:
        pasta = Path(temp)
        tls(pasta)
        db = pasta / "sessions.sqlite"
        servico = ThreadingHTTPServer(("127.0.0.1", 0), SupabaseFalso)
        Thread(target=servico.serve_forever, daemon=True).start()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        origem = f"https://127.0.0.1:{port}"
        options = dict(os.environ, AUTH_LAB_LOCAL="1", AUTH_LAB_ORIGEM=origem,
                       AUTH_LAB_SQLITE=str(db), AUTH_LAB_CIFRA=Fernet.generate_key().decode(),
                       AUTH_LAB_SUPABASE_URL=f"http://127.0.0.1:{servico.server_port}")
        with (pasta / "servidor.log").open("w+b") as log:
            proc = subprocess.Popen([sys.executable, "-m", "streamlit", "run",
                "streamlit_app.py", "--server.headless", "true",
                "--server.address", "127.0.0.1", "--server.port", str(port),
                "--server.sslCertFile", str(pasta / "cert.pem"),
                "--server.sslKeyFile", str(pasta / "key.pem"),
                "--browser.gatherUsageStats", "false"], env=options, stdout=log, stderr=log)
            try:
                limite = time.monotonic() + 30
                while time.monotonic() < limite and proc.poll() is None:
                    try:
                        resposta = requests.get(origem + "/auth/login", timeout=2, verify=pasta / "cert.pem")
                        if resposta.ok and 'name="senha"' in resposta.text:
                            break
                    except requests.RequestException:
                        pass
                    time.sleep(.25)
                else:
                    raise AssertionError("As rotas ASGI não iniciaram pelo CLI Streamlit")
                with sync_playwright() as p:
                    testar_navegador(p, origem, pasta, db, None)
                    print("Desktop Chromium: aprovado", flush=True)
                    testar_navegador(p, origem, pasta, db, p.devices["Pixel 7"])
                    print("Mobile Chromium com Pixel 7 emulado: aprovado", flush=True)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                servico.shutdown()
                log.seek(0)
                saida = log.read()
                for segredo in (b"mock-access", b"mock-refresh", b"entrada-ficticia-do-teste"):
                    assert segredo not in saida, "Segredo de teste apareceu nos logs"
                if sys.exc_info()[0]:
                    print(saida.decode(errors="replace")[-6000:])


if __name__ == "__main__":
    main()
