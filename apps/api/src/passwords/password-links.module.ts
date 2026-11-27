import { Module } from '@nestjs/common';
import { EmailModule } from '../email/email.module.js';
import { SettingsModule } from '../settings/settings.module.js';
import { PasswordsModule } from './passwords.module.js';
import {
  PasswordLinksController,
  PasswordSubmissionsController,
  PublicPasswordLinksController,
} from './password-links.controller.js';
import { PasswordLinksService } from './password-links.service.js';
import { PasswordSubmissionsService } from './password-submissions.service.js';

/**
 * Password share and request links. API process only: the controllers are
 * HTTP-only and the worker never imports this module.
 */
@Module({
  imports: [PasswordsModule, SettingsModule, EmailModule],
  controllers: [
    PasswordLinksController,
    PasswordSubmissionsController,
    PublicPasswordLinksController,
  ],
  providers: [PasswordLinksService, PasswordSubmissionsService],
})
export class PasswordLinksModule {}
