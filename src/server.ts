import dotenv from 'dotenv'
dotenv.config()

import express from 'express'
import authRoutes from './routes/authRoutes'

const app = express()
const PORT = process.env.PORT || 3000

app.use(express.json())

app.get('/', (_req, res) => {
  res.json({
    name: 'Secure-Auth RBAC Engine',
    version: '1.0.0',
    endpoints: {
      register: 'POST /auth/register',
      login: 'POST /auth/login',
      refresh: 'POST /auth/refresh',
      logout: 'POST /auth/logout',
      me: 'GET /auth/me',
      adminDashboard: 'GET /auth/admin/dashboard',
      adminUsers: 'GET /auth/admin/users',
    },
  })
})

app.use('/auth', authRoutes)

app.listen(PORT, () => {
  console.log(`Secure-Auth RBAC Engine rodando em http://localhost:${PORT}`)
})

export default app
