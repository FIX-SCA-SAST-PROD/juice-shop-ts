/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path = require('path')
import fs = require('fs')
import { type Request, type Response, type NextFunction } from 'express'

module.exports = function serveLogFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    // Build allowlist of actual log files in the logs directory
    let allowedFiles: string[] = []
    try {
      const logsDir = path.resolve('logs/')
      allowedFiles = fs.readdirSync(logsDir).filter((f: string) => {
        // Only allow .log files to prevent access to other files
        return f.endsWith('.log') || f.match(/\.log\.\d{4}-\d{2}-\d{2}$/)
      })
    } catch (err) {
      // If logs directory doesn't exist or can't be read, use empty allowlist
      allowedFiles = []
    }

    // Validate user input against allowlist using indexOf
    const safeIndex = allowedFiles.indexOf(file)
    if (safeIndex === -1) {
      res.status(403)
      next(new Error('Only .log files in the logs folder are allowed.'))
      return
    }

    // Retrieve the safe, hardcoded value from the allowlist
    const safeFile = allowedFiles.at(safeIndex)
    if (safeFile === undefined) {
      res.status(403)
      next(new Error('File not found.'))
      return
    }

    // Use only the safe value from the allowlist
    res.sendFile(path.resolve('logs/', safeFile))
  }
}
