import {
  createAssetFieldSchema,
  dropdownOptionsSchema,
  multiselectOptionsSchema,
  saveAssetFieldsSchema,
} from './asset-field.js';

describe('field visibility to clients', () => {
  const field = { name: 'Serial', slug: 'serial', fieldType: 'TEXT' as const };

  it('is off for a new field that does not say', () => {
    expect(createAssetFieldSchema.parse(field).visibleToClients).toBe(false);
  });

  it('is left unsaid, not defaulted, in a whole-list save', () => {
    const { fields } = saveAssetFieldsSchema.parse({ fields: [{ ...field, position: 0, isPrimary: true }] });
    expect(fields[0]!.visibleToClients).toBeUndefined();
  });
});

describe('choice option slugs', () => {
  const dup = {
    choices: [
      { slug: '2022', label: '2022' },
      { slug: '2025', label: '2022' },
      { slug: '2025', label: '2025' },
    ],
  };

  it.each([
    ['DROPDOWN', dropdownOptionsSchema],
    ['MULTISELECT', multiselectOptionsSchema],
  ])('%s rejects a slug used by two options, pointing at the second', (_kind, schema) => {
    const res = schema.safeParse(dup);
    expect(res.success).toBe(false);
    expect(res.error?.issues).toEqual([
      expect.objectContaining({
        path: ['choices', 2, 'slug'],
        message: 'Option slug "2025" is used by more than one option',
      }),
    ]);
  });

  it('accepts repeated labels with distinct slugs', () => {
    const res = dropdownOptionsSchema.safeParse({
      choices: [
        { slug: 'a', label: 'Same' },
        { slug: 'b', label: 'Same' },
      ],
    });
    expect(res.success).toBe(true);
  });
});
