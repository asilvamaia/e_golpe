# É Golpe? — nova interface web

Frontend Next.js para a API FastAPI existente. O Streamlit continua ativo durante a transição.

## Desenvolvimento

1. Copie `.env.example` para `.env.local`.
2. Se necessário, substitua `API_BASE_URL`; sem essa variável, o frontend usa o endpoint oficial do Fly. Se a API estiver protegida, defina também `API_KEY_SECRET`.
3. Execute `npm install` e `npm run dev`.

O segredo é usado somente pelo Route Handler no servidor e nunca é enviado ao navegador.

## Vercel

Configure o diretório raiz do projeto como `web` e cadastre as duas variáveis de ambiente. O domínio público sugerido é `fraude.servicos.ia.br`.

Durante a primeira fase, uploads na nova interface são limitados a 4 MB pelo proxy serverless. O Streamlit permanece como fallback para arquivos de até 20 MB até a implementação do upload direto assinado.

## Configuração de segurança

- Defina `API_BASE_URL` para a origem HTTPS da API publicada (sem caminho) e mantenha `API_KEY_SECRET` em variável de servidor, nunca em variável `NEXT_PUBLIC_`.
- Defina `ADMIN_WEB_ORIGIN` para a origem HTTPS exata em que o painel será acessado (sem barra final). O padrão de produção é `https://fraude.servicos.ia.br`.
- Publique a versão correspondente da API junto com o frontend. A verificação de vazamentos envia somente `{ prefix }` (cinco caracteres do SHA-1) para a API e compara a resposta no próprio navegador. Se a API estiver indisponível ou incompatível, não há resultado: a senha nunca é encaminhada como alternativa.
- O logout administrativo remove o cookie no navegador e pede a revogação da sessão à API. Se o backend não confirmar a revogação, o painel exibe esse aviso.
- Execute `npm test`, `npm run lint`, `npm run build` e `npm audit --omit=dev` antes da publicação. Os testes usam o executor nativo do Node 24 para carregar os módulos TypeScript.
