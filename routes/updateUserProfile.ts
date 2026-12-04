/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { UserModel } from '../models/user'
import challengeUtils = require('../lib/challengeUtils')
import * as utils from '../lib/utils'

const security = require('../lib/insecurity')
const cache = require('../data/datacache')
const challenges = cache.challenges

function validRedirect(redirectUrl: string): string {
  // Hardcoded list of every permitted redirect destination.
  // No dynamic construction, no domain-suffix matching.
  const validRedirectUrls = [
    '/profile',
    '/#/profile'
  ]

  // Strict equality lookup — indexOf returns -1 for anything not in the list
  const index = validRedirectUrls.indexOf(redirectUrl)

  // Reject anything not on the list — never fall back to the raw input
  if (index === -1) throw new Error('Invalid redirect URL')

  // Return the value from the hardcoded array, NOT the caller-supplied string
  return validRedirectUrls[index]
}

module.exports = function updateUserProfile () {
  return (req: Request, res: Response, next: NextFunction) => {
    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)

    if (loggedInUser) {
      UserModel.findByPk(loggedInUser.data.id).then((user: UserModel | null) => {
        if (user != null) {
          challengeUtils.solveIf(challenges.csrfChallenge, () => {
            return ((req.headers.origin?.includes('://htmledit.squarefree.com')) ??
              (req.headers.referer?.includes('://htmledit.squarefree.com'))) &&
              req.body.username !== user.username
          })
          void user.update({ username: req.body.username }).then((savedUser: UserModel) => {
            // @ts-expect-error FIXME some properties missing in savedUser
            savedUser = utils.queryResultToJson(savedUser)
            const updatedToken = security.authorize(savedUser)
            security.authenticatedUsers.put(updatedToken, savedUser)
            res.cookie('token', updatedToken)
            const redirectPath = validRedirect('/profile')
            res.location(redirectPath)
            res.redirect(redirectPath)
          })
        }
      }).catch((error: Error) => {
        next(error)
      })
    } else {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
    }
  }
}
