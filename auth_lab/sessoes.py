"""Sessões do painel. Tokens são criptografados antes de chegar ao banco."""

from contextlib import contextmanager
from hashlib import sha256
import json
import re
import secrets
import sqlite3
import time

from cryptography.fernet import Fernet
import requests


PRAZO = 30 * 24 * 60 * 60
COOKIE = "__Host-auth-lab"


class SessaoInvalida(Exception):
    pass


class AuthIndisponivel(Exception):
    pass


class SupabaseAuth:
    def __init__(self, url, chave):
        self.url = url.rstrip("/")
        self.chave = chave

    def _post(self, rota, dados=None, token=None):
        headers = {"apikey": self.chave}
        if token:
            headers["Authorization"] = "Bearer " + token
        try:
            resposta = requests.post(
                self.url + "/auth/v1/" + rota, json=dados, headers=headers,
                timeout=(3, 8), allow_redirects=False,
            )
            if resposta.status_code in (400, 401, 403):
                raise SessaoInvalida
            if not 200 <= resposta.status_code < 300:
                raise AuthIndisponivel
            if rota.startswith("logout"):
                return
            corpo = resposta.json()
            access, refresh, validade = (corpo[k] for k in ("access_token", "refresh_token", "expires_in"))
            if not all(isinstance(t, str) and t for t in (access, refresh)) or not 0 < int(validade) <= 86400:
                raise ValueError
            return access, refresh, int(validade)
        except (requests.RequestException, ValueError, KeyError, TypeError):
            raise AuthIndisponivel from None

    def entrar(self, email, senha):
        return self._post("token?grant_type=password", {"email": email, "password": senha})

    def renovar(self, refresh):
        return self._post("token?grant_type=refresh_token", {"refresh_token": refresh})

    def sair(self, access):
        self._post("logout?scope=local", token=access)


class BancoSessoes:
    def __init__(self, *, postgres=None, sqlite=None):
        if bool(postgres) == bool(sqlite):
            raise ValueError("Configure exatamente um armazenamento de sessão.")
        self.postgres = postgres
        self.sqlite = sqlite
        self.tabela = "auth_lab.sessions" if postgres else "sessions"
        if sqlite:
            with self.transacao() as banco:
                banco.execute("""CREATE TABLE IF NOT EXISTS sessions (
                    id text PRIMARY KEY, expira bigint NOT NULL,
                    token_expira bigint NOT NULL, tokens text NOT NULL)""")

    @contextmanager
    def transacao(self):
        if self.postgres:
            import psycopg
            with psycopg.connect(self.postgres, connect_timeout=5, sslmode="verify-full") as conexao:
                conexao.execute("SET LOCAL statement_timeout = '12s'")
                conexao.execute("SET LOCAL lock_timeout = '10s'")
                yield conexao
        else:
            conexao = sqlite3.connect(self.sqlite, timeout=12)
            try:
                with conexao:
                    conexao.execute("BEGIN IMMEDIATE")
                    yield conexao
            finally:
                conexao.close()

    def executar(self, conexao, sql, *args):
        if self.postgres:
            sql = sql.replace("?", "%s")
        return conexao.execute(sql, args)

    def buscar(self, conexao, chave):
        lock = " FOR UPDATE" if self.postgres else ""
        return self.executar(conexao, f"SELECT expira, token_expira, tokens FROM {self.tabela} WHERE id=?{lock}", chave).fetchone()

    def excluir(self, conexao, chave):
        self.executar(conexao, f"DELETE FROM {self.tabela} WHERE id=?", chave)


class Sessoes:
    def __init__(self, banco, chave, auth, relogio=time.time):
        self.banco = banco
        self.cifra = Fernet(chave)
        self.auth = auth
        self.relogio = relogio

    def _chave(self, identificador):
        if not identificador or not re.fullmatch(r"[A-Za-z0-9_-]{43}", identificador):
            raise SessaoInvalida
        return sha256(identificador.encode("ascii")).hexdigest()

    def _cifrar(self, access, refresh):
        return self.cifra.encrypt(json.dumps([access, refresh]).encode()).decode()

    def entrar(self, email, senha):
        access, refresh, validade = self.auth.entrar(email, senha)
        agora = int(self.relogio())
        identificador = secrets.token_urlsafe(32)
        try:
            with self.banco.transacao() as db:
                tabela = self.banco.tabela
                self.banco.executar(db, f"DELETE FROM {tabela} WHERE expira<=?", agora)
                self.banco.executar(db, f"INSERT INTO {tabela} VALUES (?,?,?,?)",
                                    self._chave(identificador), agora + PRAZO, agora + validade,
                                    self._cifrar(access, refresh))
        except Exception:
            try:
                self.auth.sair(access)
            except (SessaoInvalida, AuthIndisponivel):
                pass
            raise
        return identificador

    def acesso(self, identificador, *, renovar=False):
        chave = self._chave(identificador)
        with self.banco.transacao() as db:
            linha = self.banco.buscar(db, chave)
            agora = int(self.relogio())
            if linha and agora < linha[0]:
                try:
                    return self._acesso(db, chave, linha, agora, renovar)
                except SessaoInvalida:
                    pass
            if linha:
                self.banco.excluir(db, chave)
        raise SessaoInvalida

    def _acesso(self, db, chave, linha, agora, renovar):
        _, token_expira, tokens = linha
        access, refresh = json.loads(self.cifra.decrypt(tokens.encode()))
        if renovar or token_expira <= agora + 30:
            access, refresh, validade = self.auth.renovar(refresh)
            if self.relogio() >= linha[0]:
                raise SessaoInvalida
            self.banco.executar(db, f"UPDATE {self.banco.tabela} SET token_expira=?, tokens=? WHERE id=?",
                                agora + validade, self._cifrar(access, refresh), chave)
        return access

    def sair(self, identificador):
        chave = self._chave(identificador)
        confirmado = True
        with self.banco.transacao() as db:
            linha = self.banco.buscar(db, chave)
            if linha:
                try:
                    access = self._acesso(db, chave, linha, int(self.relogio()), False)
                    self.auth.sair(access)
                except SessaoInvalida:
                    pass
                except AuthIndisponivel:
                    confirmado = False
                self.banco.excluir(db, chave)
        return confirmado
