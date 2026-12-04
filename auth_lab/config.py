import atexit
from functools import lru_cache
import logging
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import tomllib
from urllib.parse import urlsplit

from psycopg.conninfo import conninfo_to_dict, make_conninfo
from starlette.middleware import Middleware
import streamlit as st

from auth_lab.rotas import EntradaHttp, rotas
from auth_lab.sessoes import BancoSessoes, Sessoes, SupabaseAuth


LOG = logging.getLogger(__name__)

PROJETO_LAB = "xszekjnriuzllpmcbsdo"
PAGINA = Path(__file__).with_name("pagina.py").resolve()


def banco_hospedado(config, ref):
    dsn = conninfo_to_dict(config["postgres"])
    if (not re.fullmatch(r"[a-z0-9-]+\.pooler\.supabase\.com", dsn.get("host", ""))
            or dsn.get("port") != "5432" or dsn.get("dbname") != "postgres"
            or dsn.get("user") != f"auth_lab_runner.{ref}"
            or not dsn.get("password")):
        raise ValueError
    pasta = TemporaryDirectory(prefix="auth-lab-ca-")
    atexit.register(pasta.cleanup)
    certificado = Path(pasta.name) / "supabase-ca.pem"
    certificado.write_text(config["ca_pem"], encoding="ascii")
    dsn_permitido = {campo: dsn[campo] for campo in ("host", "port", "dbname", "user", "password")}
    banco = BancoSessoes(postgres=make_conninfo(**dsn_permitido, sslrootcert=str(certificado)))
    with banco.transacao() as db:
        if db.execute("select session_user, marcador from auth_lab.identidade").fetchone() != (
            "auth_lab_runner", "laboratorio-publico-auth-v1"
        ):
            raise ValueError
    return banco


@lru_cache(maxsize=1)
def configuracao():
    if os.getenv("AUTH_LAB_LOCAL") == "1":
        origem, url = (os.environ[k] for k in ("AUTH_LAB_ORIGEM", "AUTH_LAB_SUPABASE_URL"))
        if any(urlsplit(valor).hostname not in {"127.0.0.1", "localhost"} for valor in (origem, url)):
            raise ValueError("O modo local exige endereços de loopback.")
        banco = BancoSessoes(sqlite=os.environ["AUTH_LAB_SQLITE"])
        cifra, chave = os.environ["AUTH_LAB_CIFRA"], "chave-simulada-local"
    else:
        etapa = "leitura dos Secrets"
        try:
            if os.getenv("RENDER") == "true":
                config = tomllib.loads(os.environ["AUTH_LAB_SECRETS"])["auth_lab"]
                origem = os.environ["RENDER_EXTERNAL_URL"]
                dominio = r"onrender\.com"
            else:
                config = st.secrets["auth_lab"]
                origem = config["origem"]
                dominio = r"streamlit\.app"
            url = config["url_supabase"]
            etapa = "validação da configuração"
            projeto = re.fullmatch(r"https://([a-z0-9]+)\.supabase\.co", url)
            if (not projeto or projeto[1] != PROJETO_LAB
                    or not re.fullmatch(rf"https://[a-z0-9-]+\.{dominio}", origem)):
                raise ValueError
            cifra, chave = config["cifra"], config["chave_publicavel"]
            if not chave.startswith("sb_publishable_"):
                raise ValueError
            etapa = "conexão com o banco de homologação"
            banco = banco_hospedado(config, projeto[1])
        except Exception as erro:
            LOG.error("Falha na %s (%s)", etapa, type(erro).__name__)
            raise RuntimeError("Configure os Secrets e valide o banco exclusivo de teste.") from None
    return origem, Sessoes(banco, cifra, SupabaseAuth(url, chave))


def opcoes_app():
    return {"routes": rotas(configuracao),
            "middleware": [Middleware(EntradaHttp, configuracao=configuracao)]}
