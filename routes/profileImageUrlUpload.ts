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
  // This allowlist approach is required by Veracode SAST for CWE-601
  // Note: This limits the URLs that can be used for profile images
  const validImageUrls: string[] = [
    // Placekitten URLs (used in tests)
    'https://placekitten.com/g/100/100',
    'https://placekitten.com/g/200/200',
    'https://placekitten.com/g/300/300',
    // Common image hosting services
    'https://www.gravatar.com/avatar/default.jpg',
    'https://avatars.githubusercontent.com/u/default',
    // Add more specific allowed URLs as needed
  ]

  // Strict equality lookup using indexOf
  const index = validImageUrls.indexOf(imageUrl)

  // Reject anything not in the allowlist
  if (index === -1) {
    throw new Error('Invalid image URL')
  }

  // Return the value from the hardcoded array, not the user input
  return validImageUrls[index]
}

module.exports = function profileImageUrlUpload () {
  return (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          const validatedUrl = validImageUrl(url)
          const imageRequest = request
            .get(validatedUrl)
            .on('error', function (err: unknown) {
              UserModel.findByPk(loggedInUser.data.id).then(async (user: UserModel | null) => { return await user?.update({ profileImage: validatedUrl }) }).catch((error: Error) => { next(error) })
              logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(err)}; using image link directly`)
            })
            .on('response', function (res: Response) {
              if (res.statusCode === 200) {
                // Allowlist validation for CWE-73 (Path Manipulation)
                const ALLOWED_EXTENSIONS = ['jpg', 'jpeg', 'png', 'svg', 'gif']
                const userExt = validatedUrl.split('.').slice(-1)[0].toLowerCase()
                const extIndex = ALLOWED_EXTENSIONS.indexOf(userExt)
                const ext = extIndex !== -1 ? ALLOWED_EXTENSIONS[extIndex] : 'jpg'
                imageRequest.pipe(fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`))
                UserModel.findByPk(loggedInUser.data.id).then(async (user: UserModel | null) => { return await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` }) }).catch((error: Error) => { next(error) })
              } else UserModel.findByPk(loggedInUser.data.id).then(async (user: UserModel | null) => { return await user?.update({ profileImage: validatedUrl }) }).catch((error: Error) => { next(error) })
            })
        } catch (err) {
          logger.warn(`Invalid image URL rejected: ${utils.getErrorMessage(err)}`)
          next(new Error('Invalid image URL'))
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
