/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path = require('path')
import { type Request, type Response, type NextFunction } from 'express'

module.exports = function serveKeyFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    // Hardcoded allowlist of permitted encryption key files
    const ALLOWED_FILES = ['jwt.pub', 'premium.key']

    // Validate user input against the allowlist
    const safeIndex = ALLOWED_FILES.indexOf(file)
    if (safeIndex === -1) {
      res.status(403)
      next(new Error('File not found or access denied'))
      return
    }

    // Retrieve the safe, hardcoded value from the allowlist
    const safeFile = ALLOWED_FILES.at(safeIndex)
    res.sendFile(path.resolve('encryptionkeys/', safeFile))
  }
}
