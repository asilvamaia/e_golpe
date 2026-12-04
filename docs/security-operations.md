# Operação segura do É Golpe?

## Entrega e dependências

- O backend usa Python 3.12. Edite `requirements.in`, gere o lock com
  `uv pip compile requirements.in --python-version 3.12 --generate-hashes --output-file requirements.txt`
  e confira as mudanças. O Docker instala o lock com `--require-hashes` e verifica
  a coerência das dependências com `pip check`.
- Audite as dependências resolvidas no CI (por exemplo,
  `pip-audit --require-hashes --disable-pip -r requirements.txt`) e o lock do frontend
  com `npm audit --omit=dev`. Reavalie advisories no contexto do runtime; não use
  atualizações forçadas sem validar o build.
- A imagem instala as CAs do sistema e executa o backend com UID/GID 10001.
  Somente o Nginx recebe a capacidade de escutar na porta privilegiada 80.
  Confirme em homologação a porta selecionada pelo provedor (80 ou 8080), a
  capacidade do Nginx para 80 e que o volume existente em `/data`, se montado,
  permite escrita ao UID/GID 10001. Não execute a imagem como root para contornar
  permissões. Se a plataforma não permite a capacidade, remova os listeners 80
  na configuração da imagem homologada e selecione a porta 8080 no provedor.
- Use o SHA do commit para construir, identifique o artefato por digest, e
  registre o commit/digest efetivamente publicado nos dois serviços. Valide o
  health check, a página do frontend, uma análise legítima de demonstração e
  a autenticação usando conta e segredos de homologação antes de promover.
  Mantenha a imagem anterior e um plano de rollback sem destruir dados.
- Em produção, use credenciais distintas para API e administração, HTTPS entre os
  serviços e um `API_BASE_URL` explícito apontando para o backend esperado;
  nunca exponha credenciais em variáveis `NEXT_PUBLIC_*`, artefatos ou logs.
  Configure a chave da API nos dois lados antes de promover configurações que
  a exigem e teste as integrações públicas, extensão e app móvel separadamente.

## Coletor de links e mídia

A validação do aplicativo é uma camada, não uma barreira de rede. A coleta
direta de páginas e mídias remotas fica desabilitada por padrão em produção.
O serviço ainda analisa sinais disponíveis sem abrir a página. Só defina
`ENABLE_PUBLIC_FETCH=true` depois de confirmar o isolamento de rede em
homologação:

1. Execute o coletor em serviço/processo isolado, sem credenciais da aplicação,
   sem volume compartilhado e sem acesso a bancos, APIs administrativas,
   rede privada ou metadados da infraestrutura.
2. Restrinja o tráfego de saída do coletor a DNS controlado e a HTTP/HTTPS
   públicos. Aplique o bloqueio na camada de rede a loopback, destinos privados,
   link-local, reservados e não globais (IPv4 e IPv6); use uma rede separada
   para o backend que precisa falar com o banco e os fornecedores aprovados.
3. Aplique limites de tempo, tamanho, concorrência e cotas por origem e
   operação. Verifique em homologação com conteúdo sintético e sem acessar
   serviços internos reais. Se o provedor não oferecer o isolamento necessário,
   deixe a coleta de páginas/mídia remota desabilitada até migrá-la para um ambiente
   adequado.

## Dados fora do repositório

- O repositório não deve armazenar entradas de usuários, feedbacks, dumps,
  pacotes de deploy, logs, tokens ou arquivos de ambiente. Use exemplos sintéticos.
- Antes de importar dados antigos com `scripts/migrate_to_db.py`, coloque somente
  o material autorizado no diretório de dados protegido; os arquivos são
  opcionais e não acompanham o código. Não importe registros de procedência
  incerta para a base ativa.
- Registre o mínimo necessário (sem conteúdo de mensagens, senhas, URLs com
  parâmetros ou documentos brutos). Documente a finalidade, as permissões de
  exportação e o prazo aprovado para o banco, o cache, os logs e os backups;
  implemente exclusão automática compatível com esses prazos. Aplique as
  mesmas regras aos arquivos já existentes e verifique restauração em ambiente
  isolado. Não trate um TTL de cache como retenção do banco.

## Histórico público: contenção e remoção

A remoção da árvore atual não remove cópias dos commits, tags, releases, PRs,
forks ou caches. A limpeza do histórico não foi executada.

1. O responsável deve classificar os artefatos históricos em ambiente
   restrito, sem reenviar conteúdo a ferramentas externas. Se houver dados
   reais, preserve uma cópia de custódia autorizada e avalie com o responsável
   se é necessário restringir a visibilidade e acionar o procedimento de
   incidente. Tornar o repositório privado não recolhe cópias já obtidas.
2. Revogue e rotacione imediatamente qualquer credencial confirmada como
   exposta; atualizar o arquivo ou reescrever o Git não invalida um segredo.
   Confirme dependências da extensão, do app, dos serviços e das automações
   antes de trocar credenciais.
3. Em clone separado, prepare remoção por caminhos confirmados com
   `git-filter-repo`. Revise todas as refs, tags e ativos de release.
   Verifique o resultado antes de publicar. A etapa de substituir o histórico
   remoto exige aprovação explícita e uma janela coordenada: informe
   colaboradores, interrompa publicações e defina como recuperar o estado antigo
   sem recolocar material sensível no repositório público.
4. Após a substituição aprovada, valide o remoto, peça a colaboradores que
   voltem a clonar, trate forks com seus responsáveis e use o suporte do GitHub
   quando referências de PR ou caches ainda exibirem conteúdo. Consulte o
   [procedimento do GitHub](https://docs.github.com/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository).
