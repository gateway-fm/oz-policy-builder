/// Parse a JSON document from a file, refusing one in which an object names a key twice.
///
/// Read into a `serde_json::Value`, a text keeps the last of two equal keys and says nothing. A
/// reader that keeps the first, or a person reading down the file, sees the other value, so one
/// text would describe two documents, and a reviewer could approve a spec the tool never used. Keys
/// are compared after unescaping, so `"a"` and `"\u0061"` are one key.
pub fn from_json_text<T: serde::de::DeserializeOwned>(text: &[u8]) -> serde_json::Result<T> {
    let mut document = serde_json::Deserializer::from_slice(text);
    serde::de::DeserializeSeed::deserialize(NoRepeatedKeys, &mut document)?;
    document.end()?;
    serde_json::from_slice(text)
}

/// Walks a JSON value and stops at the first object that names a key twice.
struct NoRepeatedKeys;

impl<'de> serde::de::DeserializeSeed<'de> for NoRepeatedKeys {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for NoRepeatedKeys {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    // The number is dropped unread: this pass looks only at keys, and refusing a float here
    // would refuse a document for something other than a repeated key. It reaches no hash.
    #[allow(clippy::disallowed_types)]
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut items: A) -> Result<(), A::Error> {
        while items.next_element_seed(NoRepeatedKeys)?.is_some() {}
        Ok(())
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut entries: A) -> Result<(), A::Error> {
        let mut keys = std::collections::BTreeSet::new();
        while let Some(key) = entries.next_key::<String>()? {
            if keys.contains(&key) {
                // The key is the file's own text: escaped and cut short, so a hostile file
                // cannot write control sequences or megabytes into the error.
                let mut shown: String = key.escape_debug().take(100).collect();
                if key.escape_debug().nth(100).is_some() {
                    shown.push('…');
                }
                return Err(serde::de::Error::custom(format_args!(
                    "duplicate key `{shown}`: a reader that keeps the first and one that keeps \
                     the last would see different documents"
                )));
            }
            entries.next_value_seed(NoRepeatedKeys)?;
            keys.insert(key);
        }
        Ok(())
    }
}
