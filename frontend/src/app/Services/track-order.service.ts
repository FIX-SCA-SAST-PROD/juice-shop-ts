/*
 * Copyright (c) 2014-2024 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { Injectable } from '@angular/core'
import { HttpClient } from '@angular/common/http'
import { environment } from '../../environments/environment'
import { catchError, map } from 'rxjs/operators'

@Injectable({
  providedIn: 'root'
})
export class TrackOrderService {
  private readonly hostServer = environment.hostServer
  private readonly host = this.hostServer + '/rest/track-order'

  constructor (private readonly http: HttpClient) { }

  find (params: string) {
    const sanitizedParams = this.sanitizeOrderId(params)
    return this.http.get(`${this.host}/${sanitizedParams}`).pipe(map((response: any) => response), catchError((error) => { throw error }))
  }

  private sanitizeOrderId (orderId: string): string {
    // Validate and sanitize the order ID to prevent URL manipulation
    // Order IDs should only contain alphanumeric characters, hyphens, and underscores
    const sanitized = encodeURIComponent(orderId)
    // Additional validation: ensure the encoded value doesn't contain URL manipulation characters
    if (sanitized.includes('%2F') || sanitized.includes('%3A') || sanitized.includes('%3F') || sanitized.includes('%23')) {
      throw new Error('Invalid order ID format')
    }
    return sanitized
  }
}
