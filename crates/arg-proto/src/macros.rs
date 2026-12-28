//! Declarative definitions for protocol structures (DECISIONS.md M-04).

/// Implements `Debug` for types that hold plaintext or key bytes so that it prints only the
/// type's name, as `Name { .. }`. A stray `{:?}` in a log or panic message then shows nothing
/// secret.
#[macro_export]
macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {
        $(
            impl ::core::fmt::Debug for $name {
                fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                    f.debug_struct(stringify!($name)).finish_non_exhaustive()
                }
            }
        )+
    };
}

/// Defines a structure encoded as its fields in declared order, with no padding or tags
/// (spec 00 section 4.2). Every field type implements `Encode` and `Decode`.
macro_rules! arg_struct {
    // A structure that holds plaintext or key bytes: `Debug` prints only its name (M2 WP2).
    (
        redacted;
        $(#[$m:meta])*
        $vis:vis struct $name:ident {
            $( $(#[$fm:meta])* $fvis:vis $f:ident : $t:ty ),* $(,)?
        }
    ) => {
        $(#[$m])*
        #[derive(Clone, PartialEq, Eq)]
        $vis struct $name {
            $( $(#[$fm])* $fvis $f: $t, )*
        }

        $crate::redacted_debug!($name);
        arg_struct!(@codec $name { $( $f : $t ),* });
    };
    (
        $(#[$m:meta])*
        $vis:vis struct $name:ident {
            $( $(#[$fm:meta])* $fvis:vis $f:ident : $t:ty ),* $(,)?
        }
    ) => {
        $(#[$m])*
        #[derive(Clone, Debug, PartialEq, Eq)]
        $vis struct $name {
            $( $(#[$fm])* $fvis $f: $t, )*
        }

        arg_struct!(@codec $name { $( $f : $t ),* });
    };
    (@codec $name:ident { $( $f:ident : $t:ty ),* }) => {
        impl $crate::codec::Encode for $name {
            #[allow(unused_variables)]
            fn encode(&self, out: &mut Vec<u8>) {
                $( $crate::codec::Encode::encode(&self.$f, out); )*
            }
        }

        impl $crate::codec::Decode for $name {
            #[allow(unused_variables)]
            fn decode(r: &mut $crate::codec::Reader<'_>) -> Result<Self, $crate::Error> {
                // Struct expressions evaluate their fields in the order written.
                Ok(Self { $( $f: <$t as $crate::codec::Decode>::decode(r)?, )* })
            }
        }
    };
}

/// Defines a `u16` code field (spec 00 section 4.2, rule 1). An unlisted value fails with the
/// error that section 10.2 names for that registry.
macro_rules! code_enum {
    (
        $(#[$m:meta])*
        $vis:vis enum $name:ident, unlisted = $err:ident {
            $( $(#[$vm:meta])* $v:ident = $c:literal ),+ $(,)?
        }
    ) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[repr(u16)]
        $vis enum $name {
            $( $(#[$vm])* $v = $c, )+
        }

        impl $name {
            /// Every registered value, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$v),+];

            /// The registered code.
            pub const fn code(self) -> u16 {
                self as u16
            }

            /// Looks up a code.
            pub fn from_code(code: u16) -> Result<Self, $crate::Error> {
                match code {
                    $( $c => Ok(Self::$v), )+
                    _ => Err($crate::Error::$err),
                }
            }
        }

        impl $crate::codec::Encode for $name {
            fn encode(&self, out: &mut Vec<u8>) {
                $crate::codec::Encode::encode(&self.code(), out);
            }
        }

        impl $crate::codec::Decode for $name {
            fn decode(r: &mut $crate::codec::Reader<'_>) -> Result<Self, $crate::Error> {
                Self::from_code(<u16 as $crate::codec::Decode>::decode(r)?)
            }
        }
    };
}
