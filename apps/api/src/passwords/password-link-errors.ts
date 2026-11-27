import { NotFoundException } from '@nestjs/common';

/**
 * The one answer for every dead link: unknown token, expired, used up,
 * revoked, switch off, password archived, creator deactivated. Callers must
 * not be able to tell these apart, so there is exactly one shape.
 */
export function linkUnavailable(): NotFoundException {
  return new NotFoundException({
    error: 'LinkUnavailable',
    message: 'This link is not available.',
  });
}
