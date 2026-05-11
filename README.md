# Secure-Auth RBAC Engine

Autenticação JWT com refresh tokens e controle de acesso por papel (RBAC). Feito com Node.js, TypeScript, Express, Prisma e Argon2.

## Funcionalidades

- Login e registro com senhas hasheadas (Argon2id)
- Access tokens de curta duração (15min) + refresh tokens de longa duração (7d)
- Rotação de refresh tokens: a cada renovação o anterior é invalidado
- Logout global (mata todos os tokens) ou seletivo (apenas um dispositivo)
- Middleware RBAC para proteger rotas por nível de acesso
- Permissões centralizadas em um arquivo de configuração

## Stack

Node + TypeScript + Express + Prisma (SQLite por padrão, troque para PostgreSQL no .env) + Argon2 + jsonwebtoken.

## Instalação

```bash
npm install
npx prisma generate
npx prisma db push
npm run dev
```

Configure as variáveis no `.env`:

```
JWT_ACCESS_SECRET=seu-segredo-aqui
JWT_REFRESH_SECRET=outro-segredo-aqui
```

Para gerar chaves seguras: `node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"`

## Endpoints

| Método | Rota | Descrição |
|--------|------|-----------|
| POST | /auth/register | Cadastro |
| POST | /auth/login | Login |
| POST | /auth/refresh | Renova access token |
| POST | /auth/logout | Logout global |
| POST | /auth/logout/token | Revoga refresh token específico |
| GET | /auth/me | Dados do usuário logado |
| GET | /auth/admin/dashboard | Admin apenas |
| GET | /auth/admin/users | Admin apenas |

## Como usar

Protegendo uma rota:

```ts
import { authenticate, checkRole } from '../middlewares/authMiddleware'
import { UserRole } from '../types'

router.get('/admin', authenticate, checkRole([UserRole.ADMIN]), handler)
```

Fluxo de refresh no frontend:

```ts
const refresh = async () => {
  const { data } = await api.post('/auth/refresh', {
    refreshToken: localStorage.getItem('refreshToken')
  })
  localStorage.setItem('accessToken', data.accessToken)
  localStorage.setItem('refreshToken', data.refreshToken)
}
```

## Diagrama

```
/login → accessToken (15min) + refreshToken (7d)
    ↓
accessToken expira → /refresh com refreshToken
    ↓
valida assinatura → busca no banco → não revogado? → ok
    ↓
revoga token antigo → gera novo par → retorna
```

## Testes

```bash
npm test
```

Cobre registro, login, refresh, RBAC (usuário sem permissão toma 403), logout e revogação.
