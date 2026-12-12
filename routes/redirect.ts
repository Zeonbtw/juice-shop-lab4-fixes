/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'

export function performRedirect () {
  return ({ query }: Request, res: Response, next: NextFunction) => {
    const toUrl: string = typeof query.to === 'string' ? query.to : ''
    // SECURITY FIX (Herts R., Lab 4): Open Redirect.
    // The redirect target is no longer taken from the request. We look up an exact match in the
    // server-side allowlist and redirect only to that trusted constant value.
    const trustedTarget = security.getAllowedRedirectTarget(toUrl)
    if (trustedTarget !== null) {
      challengeUtils.solveIf(challenges.redirectCryptoCurrencyChallenge, () => { return trustedTarget === 'https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW' || trustedTarget === 'https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm' || trustedTarget === 'https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6' })
      challengeUtils.solveIf(challenges.redirectChallenge, () => { return isUnintendedRedirect(trustedTarget) })
      res.redirect(trustedTarget)
    } else {
      res.status(406)
      next(new Error('Unrecognized target URL for redirect: ' + toUrl))
    }
  }
}

function isUnintendedRedirect (toUrl: string) {
  let unintended = true
  for (const allowedUrl of security.redirectAllowlist) {
    unintended = unintended && !toUrl.startsWith(allowedUrl)
  }
  return unintended
}
