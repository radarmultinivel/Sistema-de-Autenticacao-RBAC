import { Response, NextFunction } from 'express'
import { verifyAccessToken } from '../services/authService'
import { AuthenticatedRequest, UserRole } from '../types'

export function authenticate(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): void {
  const authHeader = req.headers.authorization

  if (!authHeader) {
    res.status(401).json({ error: 'Token não fornecido' })
    return
  }

  const parts = authHeader.split(' ')
  if (parts.length !== 2 || parts[0] !== 'Bearer') {
    res.status(401).json({ error: 'Formato do token inválido. Use: Bearer <token>' })
    return
  }

  const token = parts[1]

  try {
    const payload = verifyAccessToken(token)
    req.user = payload
    next()
  } catch (error: any) {
    if (error.name === 'TokenExpiredError') {
      res.status(401).json({ error: 'Token expirado', code: 'TOKEN_EXPIRED' })
      return
    }
    res.status(401).json({ error: 'Token inválido' })
  }
}

export function checkRole(allowedRoles: readonly UserRole[]) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Usuário não autenticado' })
      return
    }

    if (!allowedRoles.includes(req.user.role)) {
      res.status(403).json({
        error: 'Acesso negado: você não tem permissão para acessar este recurso',
        requiredRoles: allowedRoles,
        yourRole: req.user.role,
      })
      return
    }

    next()
  }
}
