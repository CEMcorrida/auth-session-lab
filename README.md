# Laboratório público de sessões

Aplicação independente para testar autenticação persistente em hospedagem real. A tela mostra duas amostras fictícias. O navegador recebe um identificador de sessão em cookie HttpOnly, Secure e SameSite=Strict. Os tokens ficam cifrados no Postgres de teste. A sessão tem limite absoluto de 30 dias.

## Implantação gratuita

1. Crie um repositório GitHub público separado e envie apenas os arquivos desta pasta. Mantenha os Secrets diretamente no Streamlit. O repositório inclui somente código, esquema e dados de demonstração.
2. Crie um projeto Supabase dedicado no plano Free. Execute `01_auth_lab.sql` somente nesse projeto. Mantenha o esquema `auth_lab` fora dos esquemas expostos pela Data API. Desabilite cadastros públicos em Auth e crie uma conta fictícia para teste pelo painel administrativo.
3. Configure uma senha exclusiva para o papel `auth_lab_runner` pelo prompt oculto de `\password auth_lab_runner` em um `psql` administrativo conectado por TLS verificado. Depois execute `ALTER ROLE auth_lab_runner LOGIN;`. Copie o host de **Connect → Session pooler**, na porta 5432. Use o banco `postgres` e o usuário `auth_lab_runner.<ref-do-projeto-de-teste>`. Baixe o certificado CA em **Database Settings**.
4. No Streamlit Community Cloud, crie um app público pelo novo repositório, com `streamlit_app.py` na raiz e um subdomínio próprio. Em **Advanced settings**, use Python 3.12 e cadastre os campos abaixo. Confirme a disponibilidade de uma vaga Free no Supabase antes de criar o projeto. O pooler compartilhado fornece IPv4 sem adicional dedicado.

| Campo em `[auth_lab]` | Valor a cadastrar no Streamlit |
| --- | --- |
| `origem` | Origem HTTPS exata do laboratório, sem barra final. |
| `url_supabase` | Origem HTTPS da API do projeto de teste. |
| `chave_publicavel` | Chave publicável do projeto de teste. |
| `postgres` | Conexão do usuário técnico de teste pelo Session pooler, com a senha exclusiva. |
| `ca_pem` | Certificado CA em PEM do projeto de teste. |
| `cifra` | Chave Fernet própria do laboratório, gerada e guardada em um gerenciador confiável. |

O aplicativo exige TLS com validação do nome do servidor e confere o papel restrito e o marcador exclusivo do banco antes de chamar a API de Auth. O editor do Streamlit é o único destino dos valores de configuração durante a implantação.

## Aprovação na hospedagem real

1. Em uma janela sem sessão, abra a raiz e confirme o redirecionamento para `/auth/login`. Verifique que a rota apresenta o formulário HTML e que um POST de outra origem é recusado com HTTP 403. Entre com a conta fictícia e confira a tela **Sessão ativa**.
2. No desktop e em um navegador mobile, use F5 ou recarregue. Feche completamente o navegador, reabra o mesmo perfil no endereço do app e confirme que a sessão reaparece. Inspecione apenas os atributos do cookie `__Host-auth-lab`: Secure, HttpOnly, SameSite=Strict, Path=/ e validade de até 30 dias. Confira URL, armazenamento JavaScript e logs sem registrar o valor do cookie ou dos tokens.
3. Com uma única sessão de teste, consulte somente `select expira, token_expira from auth_lab.sessions;` pelo SQL Editor do projeto isolado. Mantenha o painel ativo até perto do vencimento do token. Confirme que `token_expira` avança sozinho, `expira` fica igual e o navegador não solicita credenciais. Para acelerar uma repetição separada, use uma validade de JWT menor nas configurações Auth do projeto de teste.
4. Clique em **Sair**. Verifique que o cookie desaparece, que a linha de sessão foi removida e que uma aba antiga pede login ao recarregar. Repita em desktop e mobile. Registre navegador, dispositivo, horário e resultado, sem credenciais nem identificadores de sessão.
5. Ao encerrar a homologação, suspenda o app de teste e desabilite o login do papel técnico com `ALTER ROLE auth_lab_runner NOLOGIN;` apenas no projeto isolado.

## Teste local opcional

Em um ambiente virtual, instale `requirements.txt` e `playwright==1.65.2`. Instale Chromium com `python -m playwright install chromium`. Na raiz do pacote, execute `python -m unittest tests.test_sessoes -v` e `python -m tests.test_navegador`. A suíte usa TLS local, banco SQLite temporário e autenticação simulada, com Chromium desktop e emulação de Pixel 7.

[Implantação no Streamlit](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/deploy) · [Secrets no Streamlit](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/secrets-management) · [Conexão Postgres e pooler do Supabase](https://supabase.com/docs/guides/database/connecting-to-postgres) · [Limites do Supabase Free](https://supabase.com/docs/guides/platform/billing-on-supabase)

## Hospedagem de homologação no Render

A branch `homologacao-render` inclui um serviço web Python do plano Free. O banco e o Auth continuam no projeto Supabase `AUTH-SESSION-LAB`. Use um workspace sem método de pagamento ou com o limite de gastos definido em zero.

Crie um serviço web usando o repositório público `CEMcorrida/auth-session-lab` e selecione a branch `homologacao-render`. A configuração de build, inicialização e saúde está em `render.yaml`. Use a configuração manual do serviço se o painel de Blueprints não permitir escolher a branch.

Configure `AUTH_LAB_SECRETS` como variável de ambiente do serviço. O conteúdo usa o mesmo TOML da seção `[auth_lab]`, com os campos `url_supabase`, `chave_publicavel`, `postgres`, `ca_pem` e `cifra` do laboratório. A origem é obtida da variável `RENDER_EXTERNAL_URL` fornecida pelo Render. Valide a implantação com o roteiro de aprovação acima usando a URL HTTPS do serviço.
