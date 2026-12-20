# Sentinel — agente pessoal de segurança para Linux

Esta versão transforma a base anterior do Sentinel SOC em um projeto local, voltado a observar e investigar o próprio computador. O foco inicial é aprendizado e coleta de evidências; não é um produto multiempresa.

## O que foi reaproveitado

- Python, FastAPI, SQLAlchemy e Pydantic Settings.
- O conceito de `Alert` foi simplificado para `SecurityEvent`: uma observação não significa, por si só, que exista uma ameaça.
- `Investigation` foi mantida como conceito, agora ligada a eventos locais.
- O relacionamento muitos-para-muitos foi preservado como `investigation_events`.
- O histórico de migrations e os modelos empresariais antigos foram guardados em `backend/legacy/` para consulta. Eles não fazem parte do runtime novo.

## O que mudou

- SQLite local como banco inicial; sem Docker/PostgreSQL obrigatório.
- Remoção do conceito de organizações, usuários e ativos de clientes do núcleo ativo.
- Sessões de banco sem sessão global, testes manuais ou criação automática de tabelas no import.
- Nova cadeia Alembic independente para o esquema local. Não execute as migrations antigas contra este banco SQLite.
- Coleta inicial de processos e conexões com `psutil`, somente leitura.
- CLI e endpoint HTTP para consultar snapshots locais.

## Estrutura ativa

```text
backend/
├── alembic/                 # migrations do esquema local
├── app/
│   ├── api/                 # health e snapshot
│   ├── core/                # configurações
│   ├── db/                  # engine, Base e sessões
│   ├── models/              # SecurityEvent e Investigation
│   ├── monitoring/          # coleta local read-only
│   ├── cli.py
│   └── main.py
└── legacy/                  # modelos, migrations e sessão antigos preservados
```

## Instalação

A partir da raiz do projeto:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

## Primeiro uso: observar o computador

```bash
cd backend
alembic upgrade head
PYTHONPATH=. python -m app.cli
```

Iniciar a API:

```bash
cd backend
PYTHONPATH=. uvicorn app.main:app --reload
```

Endpoints:

- `GET /health`
- `GET /api/v1/system/snapshot`

Os limites dos snapshots podem ser ajustados por query string. A coleta trata permissões negadas como ausência de visibilidade; não tenta elevar privilégios.

## Segurança e limites atuais

- O Sentinel ainda não usa Agno nem envia dados para um LLM.
- Não existe execução de comandos arbitrários, encerramento de processos ou alteração do sistema.
- Os dados coletados podem conter nomes de processos e endereços de rede. Revise-os antes de compartilhar logs ou snapshots.
- A coleta de conexões pode retornar resultados incompletos sem permissões elevadas.
- O agente e qualquer ação de resposta serão etapas posteriores, com ferramentas específicas e aprovação humana.

## Próxima etapa de desenvolvimento

Validar a coleta local e decidir quais campos realmente são úteis. Depois, integrar Agno com ferramentas explícitas — começando por `collect_system_snapshot` — sem conceder acesso irrestrito ao shell.
