with Interfaces.C;
with Byte_Strings;
with RSPA_Format; use RSPA_Format;

package Sodium_Provider with SPARK_Mode is
   subtype Status is Interfaces.C.int;
   subtype Length is Interfaces.C.unsigned_long_long;
   use type Status, Length, Byte;

   --  Mathematical observations of the real provider, used only in proofs.
   --  Indices in Clear_Byte are one-based positions in the decrypted text.
   subtype Byte_String is Byte_Strings.Big.Big_Integer with Ghost;
   function MAC_Check (K : Key; Input, Tag : Byte_String) return Boolean
     with Ghost, Import, Global => null;
   function AEAD_Check (K : Key; IV, H, Combined : Byte_String) return Boolean
     with Ghost, Import, Global => null;
   function Decoded (K : Key; IV, H, Combined : Byte_String; I : Positive)
     return Byte with Ghost, Import, Global => null;
   function AEAD_Valid (K : Key; IV : Nonce; H, Combined : Bytes) return Boolean is
     (AEAD_Check (K, Byte_Strings.Value (IV), Byte_Strings.Value (H),
                   Byte_Strings.Value (Combined))) with Ghost;
   function Clear_Byte (K : Key; IV : Nonce; H, Combined : Bytes; I : Positive) return Byte is
     (Decoded (K, Byte_Strings.Value (IV), Byte_Strings.Value (H),
               Byte_Strings.Value (Combined), I)) with Ghost;

   --  libsodium's deterministic combined-mode result for these inputs.
   --  Its bytes are independent of the Ada bounds of the output slice.
   function Encryption (K : Key; IV : Nonce; H, Message : Bytes) return Bytes
     with Ghost, Import, Global => null, Pre => Message'Length <= Max_Text,
       Post => Encryption'Result'First = 1 and then Encryption'Result'Length = Message'Length + Inner_Size
         and then AEAD_Valid (K, IV, H, Encryption'Result)
         and then (for all I in 1 .. Message'Length =>
           Clear_Byte (K, IV, H, Encryption'Result, I) = Message (Message'First + (I - 1)));

   --  Availability is a trusted property of the linked provider. When it is
   --  operational, encryption and signing of admissible inputs succeed.
   function Sealing_Operational return Boolean with Ghost, Import, Global => null;

   procedure Encrypt (K : Key; IV : Nonce; H, Message : Bytes;
                      Combined : out Bytes; N : out Length; RC : out Status)
     with Global => null,
       Pre => H'Length <= Header_Buffer'Length and then Message'Length <= Max_Text
         and then Combined'Length = Message'Length + Inner_Size,
       Post => (if Sealing_Operational then RC = 0 and then N = Length (Combined'Length))
         and then (if RC = 0 and then N = Length (Combined'Length) then
                  Combined = Encryption (K, IV, H, Message));

   function Frame_Valid (K : Key; H, Combined : Bytes; Tag : MAC_Tag) return Boolean is
     (MAC_Check (K, Byte_Strings.Value (Byte_Strings.MAC_Input (H, Combined)),
        Byte_Strings.Value (Tag)))
     with Ghost, Pre => H'Length <= Header_Buffer'Length
       and then Combined'Length in Inner_Size .. Max_Text + Inner_Size;

   function Record_Header (IV : Nonce; AAD : Bytes) return Bytes is
     (Header (IV, AAD) (1 .. Header_Base + AAD'Length))
     with Ghost, Pre => AAD'Length <= Max_AAD;

   procedure Sign_Frame (K : Key; IV : Nonce; AAD, Combined : Bytes; Tag : out MAC_Tag; RC : out Status)
     with Global => null, Pre => AAD'Length <= Max_AAD
       and then Combined'Length in Inner_Size .. Max_Text + Inner_Size,
       Post => (if Sealing_Operational then RC = 0)
         and then (if RC = 0 then Frame_Valid (K, Record_Header (IV, AAD), Combined, Tag));

   procedure Verify_Frame (K : Key; IV : Nonce; AAD, Combined : Bytes; Tag : MAC_Tag; RC : out Status)
     with Global => null, Pre => AAD'Length <= Max_AAD
       and then Combined'Length in Inner_Size .. Max_Text + Inner_Size,
       Post => (RC = 0) = Frame_Valid (K, Record_Header (IV, AAD), Combined, Tag);

   procedure Verify_And_Decrypt (Enc, MAC : Key; IV : Nonce; AAD, Combined : Bytes; Tag : MAC_Tag;
                                 Scratch : in out Bytes; N : out Length; RC : out Status)
     with Global => null,
       Pre => AAD'Length <= Max_AAD and then Scratch'First = 1 and then Scratch'Length <= Max_Text
         and then Combined'Length = Scratch'Length + Inner_Size,
       Post => (RC = 0 and then N = Length (Scratch'Length)) =
         (Frame_Valid (MAC, Record_Header (IV, AAD), Combined, Tag)
          and then AEAD_Valid (Enc, IV, Record_Header (IV, AAD), Combined))
         and then (if RC = 0 and then N = Length (Scratch'Length) then
                     (for all I in Scratch'Range =>
                        Scratch (I) = Clear_Byte (Enc, IV, Record_Header (IV, AAD), Combined, I)));
   --  Decrypt can overwrite every scratch byte on failure.

   procedure Erase (Scratch : in out Bytes) with Global => null,
     Post => (for all I in Scratch'Range => Scratch (I) = 0);
end Sodium_Provider;
