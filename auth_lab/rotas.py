from html import escape
from urllib.parse import parse_qs

from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import HTMLResponse, RedirectResponse
from starlette.routing import Route

from auth_lab.sessoes import COOKIE, PRAZO, SessaoInvalida


HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
}


def pagina(titulo, conteudo, status=200):
    return HTMLResponse(f"""<!doctype html>
<html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(titulo)} | Laboratório de Sessões</title><style>
body{{font:1rem system-ui;max-width:26rem;margin:10vh auto;padding:1.25rem;color:#151515}}
label,input{{display:block}} input{{box-sizing:border-box;width:100%;margin:.3rem 0 1rem;padding:.65rem;font:inherit}}
button{{font:inherit;font-weight:600;padding:.65rem 1.15rem}} a{{color:inherit}}
</style><main><h1>{escape(titulo)}</h1>{conteudo}</main></html>""", status_code=status, headers=HEADERS)


def login_aviso(mensagem="", status=200):
    aviso = f'<p role="alert">{escape(mensagem)}</p>' if mensagem else ""
    return pagina("Entrar no Laboratório de Sessões", aviso + """
<form method="post" action="/auth/login">
<label for="email">E-mail</label><input id="email" name="email" type="email" autocomplete="username" required maxlength="320">
<label for="senha">Senha</label><input id="senha" name="senha" type="password" autocomplete="current-password" required maxlength="1024">
<button type="submit">Entrar</button>
</form>""", status)


def voltar():
    return RedirectResponse("/", status_code=303, headers=HEADERS)


class EntradaHttp(BaseHTTPMiddleware):
    def __init__(self, app, configuracao):
        super().__init__(app)
        self.configuracao = configuracao

    async def dispatch(self, request, call_next):
        if request.method == "GET" and request.url.path == "/":
            identificador = request.cookies.get(COOKIE)
            if not identificador:
                return RedirectResponse("/auth/login", status_code=303, headers=HEADERS)
            try:
                _, sessoes = await run_in_threadpool(self.configuracao)
                await run_in_threadpool(sessoes.acesso, identificador)
            except SessaoInvalida:
                return RedirectResponse("/auth/login", status_code=303, headers=HEADERS)
            except Exception:
                return login_aviso("A autenticação está temporariamente indisponível.", 503)
            response = await call_next(request)
            response.headers["Cache-Control"] = "no-store"
            response.headers["Referrer-Policy"] = "same-origin"
            return response
        return await call_next(request)


def rotas(configuracao):
    async def origem_da_solicitacao(request):
        origem = request.headers.get("origin")
        if not origem or request.headers.get("sec-fetch-site") == "cross-site":
            return None
        origem_configurada, sessoes = await run_in_threadpool(configuracao)
        return sessoes if origem == origem_configurada else None

    async def login(request):
        if request.method == "GET":
            return login_aviso()
        try:
            sessoes = await origem_da_solicitacao(request)
        except RuntimeError:
            return login_aviso("A autenticação está temporariamente indisponível.", 503)
        if sessoes is None:
            return pagina("Solicitação recusada", "", 403)
        if request.headers.get("content-type", "").partition(";")[0] != "application/x-www-form-urlencoded":
            return login_aviso("Formato de formulário inválido.", 415)
        corpo = bytearray()
        async for bloco in request.stream():
            if len(corpo) + len(bloco) > 8192:
                return login_aviso("Formulário muito longo.", 413)
            corpo.extend(bloco)
        try:
            campos = parse_qs(corpo.decode("ascii"), strict_parsing=True, max_num_fields=2, errors="strict")
            email, = campos["email"]
            senha, = campos["senha"]
            if not (0 < len(email) <= 320 and 0 < len(senha) <= 1024):
                raise ValueError
        except (ValueError, KeyError):
            return login_aviso("Confira o e-mail e a senha.", 400)
        try:
            atual = request.cookies.get(COOKIE)
            if atual:
                try:
                    await run_in_threadpool(sessoes.acesso, atual)
                    return voltar()
                except SessaoInvalida:
                    pass
            identificador = await run_in_threadpool(sessoes.entrar, email.strip(), senha)
        except SessaoInvalida:
            return login_aviso("Não foi possível entrar. Confira suas credenciais.", 401)
        except Exception:
            return login_aviso("A autenticação está temporariamente indisponível.", 503)
        resposta = voltar()
        resposta.set_cookie(COOKIE, identificador, max_age=PRAZO, path="/", secure=True,
                            httponly=True, samesite="strict")
        return resposta

    async def logout(request):
        if request.method == "GET":
            return pagina("Sair do Laboratório de Sessões", """
<form method="post" action="/auth/logout"><button type="submit">Encerrar sessão</button></form>
<p><a href="/">Voltar ao painel</a></p>""")
        try:
            sessoes = await origem_da_solicitacao(request)
        except RuntimeError:
            return login_aviso("A autenticação está temporariamente indisponível.", 503)
        if sessoes is None:
            return pagina("Solicitação recusada", "", 403)
        try:
            confirmado = await run_in_threadpool(sessoes.sair, request.cookies.get(COOKIE))
        except SessaoInvalida:
            confirmado = True
        except Exception:
            return pagina("Não foi possível encerrar a sessão", '<p><a href="/auth/logout">Tentar novamente</a></p>', 503)
        resposta = voltar() if confirmado else login_aviso(
            "Sessão do painel encerrada. O Supabase está temporariamente indisponível.")
        resposta.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="strict")
        return resposta

    return [Route("/auth/login", login, methods=["GET", "POST"]),
            Route("/auth/logout", logout, methods=["GET", "POST"])]
