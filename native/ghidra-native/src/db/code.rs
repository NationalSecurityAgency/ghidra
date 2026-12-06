//! Pure row-body decoders for the LS-2 `code` slice (M1, read-only).
//!
//! A body is exactly the `DBRecord.write` byte string for the table schema:
//! big-endian integers, `STRING`/`BINARY` = `i32 len (-1 = null) | bytes`, and
//! `BOOLEAN` = one byte (0/1).

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ProjectError {
    Malformed(&'static str),
}

struct Reader<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, at: 0 }
    }

    fn take(&mut self, n: usize, what: &'static str) -> Result<&'a [u8], ProjectError> {
        if n > self.buf.len().saturating_sub(self.at) {
            return Err(ProjectError::Malformed(what));
        }
        let s = &self.buf[self.at..self.at + n];
        self.at += n;
        Ok(s)
    }

    fn i32(&mut self, what: &'static str) -> Result<i32, ProjectError> {
        let b = self.take(4, what)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn i64(&mut self, what: &'static str) -> Result<i64, ProjectError> {
        let b = self.take(8, what)?;
        Ok(i64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn u8(&mut self, what: &'static str) -> Result<u8, ProjectError> {
        Ok(self.take(1, what)?[0])
    }

    fn finish(self, what: &'static str) -> Result<(), ProjectError> {
        if self.at == self.buf.len() {
            Ok(())
        } else {
            Err(ProjectError::Malformed(what))
        }
    }
}

pub(crate) fn decode_instruction(body: &[u8]) -> Result<(i32, u8), ProjectError> {
    let mut r = Reader::new(body);
    let proto = r.i32("instruction.proto_id")?;
    let flags = r.u8("instruction.flags")?;
    r.finish("instruction.trailing")?;
    Ok((proto, flags))
}

pub(crate) fn decode_data(body: &[u8]) -> Result<i64, ProjectError> {
    let mut r = Reader::new(body);
    let datatype = r.i64("data.datatype_id")?;
    r.finish("data.trailing")?;
    Ok(datatype)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn be_i32(v: i32) -> [u8; 4] {
        v.to_be_bytes()
    }

    fn be_i64(v: i64) -> [u8; 8] {
        v.to_be_bytes()
    }

    #[test]
    fn instruction_decodes_exact_five_bytes() {
        let mut b = Vec::new();
        b.extend_from_slice(&be_i32(42));
        b.push(0xA5);
        assert_eq!(decode_instruction(&b), Ok((42, 0xA5)));
    }

    #[test]
    fn instruction_rejects_truncated_and_trailing() {
        assert!(decode_instruction(&[0, 0, 0]).is_err());
        let mut b = Vec::new();
        b.extend_from_slice(&be_i32(1));
        b.push(0);
        b.push(0); // trailing
        assert!(decode_instruction(&b).is_err());
    }

    #[test]
    fn data_decodes_exact_eight_bytes() {
        assert_eq!(
            decode_data(&be_i64(0x0102_0304_0506_0708)),
            Ok(0x0102_0304_0506_0708)
        );
        assert!(decode_data(&be_i64(1)[..7]).is_err());
        let mut b = be_i64(1).to_vec();
        b.push(0);
        assert!(decode_data(&b).is_err());
    }
}
