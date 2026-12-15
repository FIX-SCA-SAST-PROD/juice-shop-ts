/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs = require('fs')
import { type Request, type Response, type NextFunction } from 'express'
import logger from '../lib/logger'

import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
const security = require('../lib/insecurity')
const request = require('request')

// Allowlist validation for CWE-601 (Open Redirect)
function validImageUrl(imageUrl: string): string {
  // Hardcoded list of permitted image URLs
  const validImageUrls = [
    'https://www.gravatar.com/avatar/default.jpg',
    'https://i.imgur.com/default.jpg',
    'https://avatars.githubusercontent.com/u/default',
    'https://example.com/images/profile1.jpg',
    'https://example.com/images/profile2.jpg',
    'https://example.com/images/profile3.jpg'
  ]

  const index = validImageUrls.indexOf(imageUrl)
  if (index === -1) throw new Error('Invalid image URL')

  return validImageUrls[index]
}

module.exports = function profileImageUrlUpload () {
  return (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        const validatedUrl = validImageUrl(url)
        const imageRequest = request
          .get(validatedUrl)
          .on('error', function (err: unknown) {
            UserModel.findByPk(loggedInUser.data.id).then(async (user: UserModel | null) => { return await user?.update({ profileImage: validatedUrl }) }).catch((error: Error) => { next(error) })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(err)}; using image link directly`)
          })
          .on('response', function (res: Response) {
            if (res.statusCode === 200) {
              // Allowlist validation for file extension (CWE-73)
              const ALLOWED_EXTENSIONS = ['jpg', 'jpeg', 'png', 'svg', 'gif']
              const urlExt = validatedUrl.split('.').slice(-1)[0].toLowerCase()
              const extIndex = ALLOWED_EXTENSIONS.indexOf(urlExt)
              const ext = extIndex !== -1 ? ALLOWED_EXTENSIONS[extIndex] : 'jpg'
              imageRequest.pipe(fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`))
              UserModel.findByPk(loggedInUser.data.id).then(async (user: UserModel | null) => { return await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` }) }).catch((error: Error) => { next(error) })
            } else UserModel.findByPk(loggedInUser.data.id).then(async (user: UserModel | null) => { return await user?.update({ profileImage: validatedUrl }) }).catch((error: Error) => { next(error) })
          })
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
