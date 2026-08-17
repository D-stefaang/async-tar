use std::str;

use async_std::io;

use crate::other;

/// An iterator over the pax extensions in an archive entry.
///
/// This iterator yields structures which can themselves be parsed into
/// key/value pairs.
pub struct PaxExtensions<'entry> {
    data: &'entry [u8],
}

/// A key/value pair corresponding to a pax extension.
pub struct PaxExtension<'entry> {
    key: &'entry [u8],
    value: &'entry [u8],
}

pub fn pax_extensions(a: &[u8]) -> PaxExtensions {
    PaxExtensions { data: a }
}

impl<'entry> Iterator for PaxExtensions<'entry> {
    type Item = io::Result<PaxExtension<'entry>>;

    fn next(&mut self) -> Option<io::Result<PaxExtension<'entry>>> {
        // Each PAX extended header record has the form `<length> <key>=<value>\n`,
        // where `<length>` is the record's total length in decimal ASCII,
        // counting itself, the space, the key, the `=`, the value, and the
        // trailing newline. Record boundaries must be determined from this
        // length prefix rather than by scanning for `\n`, since `<value>` may
        // be arbitrary binary data (e.g. a macOS code-signing xattr blob) that
        // can legitimately contain embedded newline bytes.
        while !self.data.is_empty() {
            if self.data[0] == b'\n' {
                self.data = &self.data[1..];
                continue;
            }

            let space_idx = match self.data.iter().position(|b| *b == b' ') {
                Some(idx) => idx,
                None => {
                    self.data = &[];
                    return Some(Err(other("malformed pax extension")));
                }
            };

            let total_len = match str::from_utf8(&self.data[..space_idx])
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
            {
                Some(len) if len >= space_idx + 1 && len <= self.data.len() => len,
                _ => {
                    self.data = &[];
                    return Some(Err(other("malformed pax extension")));
                }
            };

            let record = &self.data[..total_len];
            self.data = &self.data[total_len..];

            let kv = &record[space_idx + 1..];
            let kv = kv.strip_suffix(b"\n").unwrap_or(kv);

            return Some(
                kv.iter()
                    .position(|b| *b == b'=')
                    .map(|equals| PaxExtension {
                        key: &kv[..equals],
                        value: &kv[equals + 1..],
                    })
                    .ok_or_else(|| other("malformed pax extension")),
            );
        }

        None
    }
}

impl<'entry> PaxExtension<'entry> {
    /// Returns the key for this key/value pair parsed as a string.
    ///
    /// May fail if the key isn't actually utf-8.
    pub fn key(&self) -> Result<&'entry str, str::Utf8Error> {
        str::from_utf8(self.key)
    }

    /// Returns the underlying raw bytes for the key of this key/value pair.
    pub fn key_bytes(&self) -> &'entry [u8] {
        self.key
    }

    /// Returns the value for this key/value pair parsed as a string.
    ///
    /// May fail if the value isn't actually utf-8.
    pub fn value(&self) -> Result<&'entry str, str::Utf8Error> {
        str::from_utf8(self.value)
    }

    /// Returns the underlying raw bytes for this value of this key/value pair.
    pub fn value_bytes(&self) -> &'entry [u8] {
        self.value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_records() {
        let data = b"20 path=foo/bar/baz\n14 size=12345\n";
        let mut extensions = pax_extensions(data);

        let ext1 = extensions.next().unwrap().unwrap();
        assert_eq!(ext1.key().unwrap(), "path");
        assert_eq!(ext1.value().unwrap(), "foo/bar/baz");

        let ext2 = extensions.next().unwrap().unwrap();
        assert_eq!(ext2.key().unwrap(), "size");
        assert_eq!(ext2.value().unwrap(), "12345");

        assert!(extensions.next().is_none());
    }

    #[test]
    fn parses_records_with_embedded_newlines_in_the_value() {
        // A value containing embedded `\n` (0x0A) bytes, as found in
        // macOS code-signing xattrs.
        let key = b"SCHILY.xattr.com.apple.cs.CodeSignature";
        let value = b"binary\nwith\nnewlines\nand\x00nulls";
        let kv_len = key.len() + 1 + value.len();

        let mut data = Vec::new();
        // Try lengths until the decimal representation of the total record
        // length is self-consistent (it depends on its own digit count).
        let mut total_len = kv_len + 1 /* space */ + 1 /* trailing newline */;
        loop {
            let candidate_len = total_len.to_string().len() + 1 + kv_len + 1;
            if candidate_len == total_len {
                break;
            }
            total_len = candidate_len;
        }
        data.extend_from_slice(total_len.to_string().as_bytes());
        data.push(b' ');
        data.extend_from_slice(key);
        data.push(b'=');
        data.extend_from_slice(value);
        data.push(b'\n');
        data.extend_from_slice(b"14 size=12345\n");

        let mut extensions = pax_extensions(&data);

        let ext1 = extensions.next().unwrap().unwrap();
        assert_eq!(ext1.key_bytes(), &key[..]);
        assert_eq!(ext1.value_bytes(), &value[..]);

        let ext2 = extensions.next().unwrap().unwrap();
        assert_eq!(ext2.key().unwrap(), "size");
        assert_eq!(ext2.value().unwrap(), "12345");

        assert!(extensions.next().is_none());
    }
}
