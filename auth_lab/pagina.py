import streamlit as st

from auth_lab.config import configuracao
from auth_lab.sessoes import COOKIE, SessaoInvalida


st.set_page_config(page_title="Laboratório de Sessões")


@st.fragment(run_every=10)
def demonstracao():
    try:
        _, sessoes = configuracao()
        sessoes.acesso(st.context.cookies.get(COOKIE))
    except SessaoInvalida:
        st.html('<p><a href="/auth/login">Entrar</a></p>')
        return
    except Exception:
        st.error("O serviço de sessão está temporariamente indisponível.")
        return
    st.title("Sessão ativa")
    st.caption("Ambiente de teste com dados fictícios.")
    st.table({"Experimento": ["Amostra A", "Amostra B"], "Medições fictícias": [7, 12]})
    st.html('<form method="post" action="/auth/logout"><button type="submit">Sair</button></form>')


demonstracao()
