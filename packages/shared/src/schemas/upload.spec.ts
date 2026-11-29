import { fileFieldEntrySchema } from './upload.js';

describe('fileFieldEntrySchema', () => {
  const entry = {
    uploadId: 'ABCDEF00-0000-4000-8000-00000000000A',
    filename: 'f.pdf',
    mimeType: 'application/pdf',
    sizeBytes: 1,
  };

  it('lower-cases the upload id', () => {
    expect(fileFieldEntrySchema.parse(entry).uploadId).toBe('abcdef00-0000-4000-8000-00000000000a');
  });

  it('still refuses a value that is not an id', () => {
    expect(fileFieldEntrySchema.safeParse({ ...entry, uploadId: 'NOT-AN-ID' }).success).toBe(false);
  });
});
