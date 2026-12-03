from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from cryptography.fernet import Fernet

from auth_lab.sessoes import AuthIndisponivel, BancoSessoes, PRAZO, SessaoInvalida, Sessoes


class Auth:
    def __init__(self):
        self.renovacoes = 0
        self.revogados = []
        self.indisponivel = False

    def entrar(self, email, senha):
        return "access-inicial", "refresh-inicial", 120

    def renovar(self, refresh):
        if self.indisponivel:
            raise AuthIndisponivel
        self.renovacoes += 1
        return "access-novo", "refresh-novo", 120

    def sair(self, access):
        self.revogados.append(access)


class TestSessoes(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "sessoes.sqlite"
        self.chave = Fernet.generate_key()
        self.agora = 10000
        self.auth = Auth()
        self.sessoes = self.reabrir()
        self.id = self.sessoes.entrar("fake@example.invalid", "senha-ficticia")

    def reabrir(self):
        return Sessoes(BancoSessoes(sqlite=self.db), self.chave, self.auth, lambda: self.agora)

    def test_persiste_cifrado_e_logout_revoga(self):
        reaberta = self.reabrir()
        self.assertEqual(reaberta.acesso(self.id), "access-inicial")
        for segredo in ("access-inicial", "refresh-inicial", "senha-ficticia", self.id):
            self.assertNotIn(segredo.encode(), self.db.read_bytes())
        self.assertTrue(reaberta.sair(self.id))
        self.assertEqual(self.auth.revogados, ["access-inicial"])
        with self.assertRaises(SessaoInvalida):
            self.reabrir().acesso(self.id)

    def test_renovacao_concorrente_e_prazo_absoluto(self):
        self.agora += 100
        with ThreadPoolExecutor(max_workers=8) as pool:
            tokens = list(pool.map(lambda _: self.reabrir().acesso(self.id), range(8)))
        self.assertEqual(tokens, ["access-novo"] * 8)
        self.assertEqual(self.auth.renovacoes, 1)
        self.agora = 10000 + PRAZO
        with self.assertRaises(SessaoInvalida):
            self.reabrir().acesso(self.id)
        self.assertEqual(self.auth.renovacoes, 1)

    def test_instabilidade_provisoria_preserva_sessao(self):
        self.agora += 100
        self.auth.indisponivel = True
        with self.assertRaises(AuthIndisponivel):
            self.sessoes.acesso(self.id)
        self.auth.indisponivel = False
        self.assertEqual(self.sessoes.acesso(self.id), "access-novo")
