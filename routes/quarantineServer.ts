/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path = require('path')
import { type Request, type Response, type NextFunction } from 'express'

module.exports = function serveQuarantineFiles () {
  return ({ params, query }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    // CWE-73 fix: Hardcoded allowlist of permitted quarantine files
    const ALLOWED_FILES = [
      'juicy_malware_linux_amd_64.url',
      'juicy_malware_linux_arm_64.url',
      'juicy_malware_macos_64.url',
      'juicy_malware_windows_64.exe.url'
    ]

    // Validate user input against allowlist
    const safeIndex = ALLOWED_FILES.indexOf(file)
    if (safeIndex === -1) {
      res.status(403)
      next(new Error('Access to this file is not permitted'))
      return
    }

    // Retrieve the safe, hardcoded value from the allowlist
    const safeFile = ALLOWED_FILES.at(safeIndex)
    res.sendFile(path.resolve('ftp/quarantine/', safeFile))
  }
}
