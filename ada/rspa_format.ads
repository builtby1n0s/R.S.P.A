with Interfaces;

package RSPA_Format with SPARK_Mode, Pure is
   subtype Byte is Interfaces.Unsigned_8;
   use type Byte;
   type Bytes is array (Positive range <>) of Byte with Component_Size => 8;
   subtype Key is Bytes (1 .. 32);
   subtype Nonce is Bytes (1 .. 24);
   subtype MAC_Tag is Bytes (1 .. 32);

   Version      : constant Byte := 16#03#;
   Max_AAD      : constant := 4_096;
   Max_Text     : constant := 65_536;
   Inner_Size   : constant := 16;
   Nonce_First  : constant := 2;
   Cipher_First : constant := Nonce_First + Nonce'Length;
   Overhead     : constant := Cipher_First - 1 + Inner_Size + MAC_Tag'Length;
   subtype Record_Size is Natural range Overhead .. Overhead + Max_Text;
   subtype Text_Size is Natural range 0 .. Max_Text;

   type Layout is record
      Count       : Text_Size;
      Inner_First : Positive;
      Outer_First : Positive;
   end record;

   function Fields (Size : Record_Size) return Layout with
     Post => Fields'Result.Count = Size - Overhead
       and then Fields'Result.Inner_First = Cipher_First + Fields'Result.Count
       and then Fields'Result.Outer_First = Fields'Result.Inner_First + Inner_Size
       and then Fields'Result.Outer_First + MAC_Tag'Length = Size + 1;

   --  Only the used prefixes are passed to libsodium. Fixed return bounds
   --  also avoid the GNAT secondary stack on Rust-created threads.
   Header_Base : constant := 3 * 4 + 1 + Nonce'Length;
   subtype Header_Buffer is Bytes (1 .. Header_Base + Max_AAD);
   subtype Prefix is Bytes (1 .. 4);
   function BE32 (N : Natural) return Prefix is
     (Byte (N / 2**24), Byte ((N / 2**16) mod 256),
      Byte ((N / 2**8) mod 256), Byte (N mod 256));

   function Header (IV : Nonce; AAD : Bytes) return Header_Buffer
     with Pre => AAD'Length <= Max_AAD,
       Post => Header'Result (1 .. Header_Base + AAD'Length) =
         BE32 (1) & Version & BE32 (Nonce'Length) & IV & BE32 (AAD'Length) & AAD
         and then Header'Result (1 .. 4) = BE32 (1) and then Header'Result (5) = Version
         and then Header'Result (6 .. 9) = BE32 (Nonce'Length)
         and then Header'Result (10 .. 33) = IV and then Header'Result (34 .. 37) = BE32 (AAD'Length)
         and then Header'Result (38 .. Header_Base + AAD'Length) = AAD;

end RSPA_Format;
