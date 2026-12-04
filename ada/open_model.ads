with RSPA_Format; use RSPA_Format;
with Sodium_Provider;

--  Functional specification, independent of the order of operations and
--  storage in Records.Open_Record. Only the provider predicates are axioms.
package Open_Model with SPARK_Mode, Ghost is
   function Outer_Valid (MAC : Key; AAD, Wire : Bytes) return Boolean is
     (declare
         Pos : constant Positive := Wire'Last - MAC_Tag'Length + 1;
         H : constant Header_Buffer := Header (Wire (Nonce_First .. Cipher_First - 1), AAD);
      begin
         Sodium_Provider.Frame_Valid (MAC, H (1 .. Header_Base + AAD'Length),
                                      Wire (Cipher_First .. Pos - 1), Wire (Pos .. Wire'Last)))
     with Pre => Wire'First = 1 and then Wire'Length in Record_Size and then AAD'Length <= Max_AAD;

   function Tags_Valid (Enc, MAC : Key; AAD, Wire : Bytes) return Boolean is
     (declare
         Outer_Pos : constant Positive := Wire'Last - MAC_Tag'Length + 1;
         IV : constant Nonce := Wire (Nonce_First .. Cipher_First - 1);
         Combined : Bytes renames Wire (Cipher_First .. Outer_Pos - 1);
         H : constant Header_Buffer := Header (IV, AAD);
         Used_H : Bytes renames H (1 .. Header_Base + AAD'Length);
      begin
         Outer_Valid (MAC, AAD, Wire)
         and then Sodium_Provider.AEAD_Valid (Enc, IV, Used_H, Combined))
     with Pre => Wire'First = 1 and then Wire'Length in Record_Size
       and then AAD'Length <= Max_AAD;

   function Plain_Byte (Enc : Key; AAD, Wire : Bytes; I : Positive) return Byte is
     (declare
         IV : constant Nonce := Wire (Nonce_First .. Cipher_First - 1);
         H : constant Header_Buffer := Header (IV, AAD);
      begin
         Sodium_Provider.Clear_Byte
           (Enc, IV, H (1 .. Header_Base + AAD'Length),
            Wire (Cipher_First .. Wire'Last - MAC_Tag'Length), I))
     with Pre => Wire'First = 1 and then Wire'Length in Record_Size
       and then AAD'Length <= Max_AAD and then I <= Wire'Length - Overhead;
end Open_Model;
