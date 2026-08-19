/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns'
import ipaddr from 'ipaddr.js'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

const UNSAFE_RANGES = [
  'loopback',
  'private',
  'linkLocal',
  'unspecified',
  'broadcast',
  'multicast',
  'carrierGradeNat',
  'uniqueLocal',
  'reserved'
]

async function isSafeUrl (urlStr: string): Promise<boolean> {
  try {
    const parsedUrl = new URL(urlStr)
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return false
    }

    let hostname = parsedUrl.hostname
    if (!hostname) {
      return false
    }

    if (hostname.startsWith('[') && hostname.endsWith(']')) {
      hostname = hostname.slice(1, -1)
    }

    if (ipaddr.isValid(hostname)) {
      let addr = ipaddr.parse(hostname)
      if (addr.kind() === 'ipv6') {
        const ipv6Addr = addr as any
        if (ipv6Addr.isIPv4MappedAddress()) {
          addr = ipv6Addr.toIPv4Address()
        }
      }
      const range = addr.range()
      if (UNSAFE_RANGES.includes(range)) {
        return false
      }
      return true
    }

    const addresses = await dns.promises.lookup(hostname, { all: true })
    
    for (const addrInfo of addresses) {
      const ip = addrInfo.address
      if (!ipaddr.isValid(ip)) {
        return false
      }
      let addr = ipaddr.parse(ip)
      if (addr.kind() === 'ipv6') {
        const ipv6Addr = addr as any
        if (ipv6Addr.isIPv4MappedAddress()) {
          addr = ipv6Addr.toIPv4Address()
        }
      }
      const range = addr.range()
      if (UNSAFE_RANGES.includes(range)) {
        return false
      }
    }
    return true
  } catch (error) {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (typeof url === 'string' && url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        if (typeof url !== 'string' || !(await isSafeUrl(url))) {
          next(new Error('Blocked unsafe URL'))
          return
        }
        try {
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
