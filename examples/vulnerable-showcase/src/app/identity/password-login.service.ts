import { HttpClient } from '@angular/common/http';
import { Injectable, inject, signal } from '@angular/core';

const TOKEN_ENDPOINT = 'https://login.example.com/oauth/token';

export interface PartnerClient {
  id: string;
  /** Delivered to the browser by the configuration endpoint (synthetic). */
  clientSecret: string;
}

@Injectable({ providedIn: 'root' })
export class AuthenticationState {
  readonly isSignedIn = signal(false);
  readonly isAdmin = signal(false);
}

@Injectable({ providedIn: 'root' })
export class PasswordLoginService {
  private readonly http = inject(HttpClient);

  /** NGB114: the application collects the identity provider password itself. */
  signIn(username: string, password: string) {
    return this.http.post(TOKEN_ENDPOINT, { grant_type: 'password', username, password });
  }

  /** NGB115: a public client cannot keep a client secret. */
  partnerToken(client: PartnerClient) {
    return this.http.post(TOKEN_ENDPOINT, { grant_type: 'client_credentials', client_id: client.id, client_secret: client.clientSecret });
  }
}
