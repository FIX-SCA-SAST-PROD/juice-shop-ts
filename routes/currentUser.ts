/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import challengeUtils = require('../lib/challengeUtils')
import { type Request, type Response } from 'express'

const security = require('../lib/insecurity')
const cache = require('../data/datacache')
const challenges = cache.challenges

function validCallback(callbackName: string | undefined): string {
  // Hardcoded list of permitted JSONP callback names
  const validCallbacks = [
    'callback',
    'jsonpCallback',
    'cb',
    'jQuery',
    'angular.callbacks._0',
    'angular.callbacks._1',
    'angular.callbacks._2',
    'angular.callbacks._3',
    'angular.callbacks._4',
    'angular.callbacks._5',
    'angular.callbacks._6',
    'angular.callbacks._7',
    'angular.callbacks._8',
    'angular.callbacks._9'
  ]

  // Strict equality lookup
  const index = validCallbacks.indexOf(callbackName as string)

  // Reject anything not on the list
  if (index === -1) throw new Error('Invalid callback name')

  // Return the value from the hardcoded array
  return validCallbacks[index]
}

module.exports = function retrieveLoggedInUser () {
  return (req: Request, res: Response) => {
    let user
    try {
      if (security.verify(req.cookies.token)) {
        user = security.authenticatedUsers.get(req.cookies.token)
      }
    } catch (err) {
      user = undefined
    } finally {
      const response = { user: { id: (user?.data ? user.data.id : undefined), email: (user?.data ? user.data.email : undefined), lastLoginIp: (user?.data ? user.data.lastLoginIp : undefined), profileImage: (user?.data ? user.data.profileImage : undefined) } }
      if (req.query.callback === undefined) {
        res.json(response)
      } else {
        try {
          validCallback(req.query.callback as string)
          challengeUtils.solveIf(challenges.emailLeakChallenge, () => { return true })
          res.jsonp(response)
        } catch (err) {
          res.status(400).json({ error: 'Invalid callback parameter' })
        }
      }
    }
  }
}
