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
    // Construct URL with hardcoded base and encoded user input to prevent open redirect
    const safeUrl = this.host + '/' + encodeURIComponent(params)
    return this.http.get(safeUrl).pipe(map((response: any) => response), catchError((error) => { throw error }))
  }
}
