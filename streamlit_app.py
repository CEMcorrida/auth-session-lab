import streamlit as st

from auth_lab.config import PAGINA, opcoes_app

app = st.App(PAGINA, **opcoes_app())
