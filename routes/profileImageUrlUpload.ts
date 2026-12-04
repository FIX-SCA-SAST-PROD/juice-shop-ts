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

// Veracode-approved allowlist validation for CWE-601
function validRedirect(redirectUrl: string): string {
  // Hardcoded list of every permitted URL destination.
  // No dynamic construction, no domain-suffix matching.
  const validRedirectUrls = [
    'https://www.gravatar.com/avatar/default.jpg',
    'https://secure.gravatar.com/avatar/default.jpg',
    'https://i.imgur.com/default.jpg',
    'https://images.unsplash.com/photo-default',
    'https://via.placeholder.com/150'
  ]

  // Strict equality lookup — indexOf returns -1 for anything not in the list
  const index = validRedirectUrls.indexOf(redirectUrl)

  // Reject anything not on the list — never fall back to the raw input
  if (index === -1) throw new Error('Invalid redirect URL')

  // Return the value from the hardcoded array, NOT the caller-supplied string
  return validRedirectUrls[index]
}

// Veracode-approved allowlist validation for CWE-73
function validFileExtension(ext: string): string {
  const validExtensions = ['jpg', 'jpeg', 'png', 'svg', 'gif']
  const index = validExtensions.indexOf(ext.toLowerCase())
  if (index === -1) {
    throw new Error('Invalid file extension')
  }
  return validExtensions[index]
}

module.exports = function profileImageUrlUpload () {
  return (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        const validatedUrl = validRedirect(url)
        const imageRequest = request
          .get(validatedUrl)
          .on('error', function (err: unknown) {
            UserModel.findByPk(loggedInUser.data.id).then(async (user: UserModel | null) => { return await user?.update({ profileImage: validatedUrl }) }).catch((error: Error) => { next(error) })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(err)}; using image link directly`)
          })
          .on('response', function (res: Response) {
            if (res.statusCode === 200) {
              const userExt = validatedUrl.split('.').slice(-1)[0].toLowerCase()
              const candidateExt = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(userExt) ? userExt : 'jpg'
              const ext = validFileExtension(candidateExt)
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
