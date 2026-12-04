with Ada.Numerics.Big_Numbers.Big_Integers_Ghost;
with RSPA_Format; use RSPA_Format;

--  An injective representation of a byte string, independent of Ada slice
--  bounds and backing storage. The leading 1 distinguishes zero prefixes.
package Byte_Strings with SPARK_Mode, Ghost is
   package Big renames Ada.Numerics.Big_Numbers.Big_Integers_Ghost;
   use type Big.Big_Integer, Byte;

   function Value (B : Bytes) return Big.Big_Integer
     with Subprogram_Variant => (Decreases => B'Length),
       Post => Value'Result >= 1 and then (if B'Length > 0 then Value'Result >= 256);

   procedure Equal_Bytes (A, B : Bytes)
     with Pre => Value (A) = Value (B),
       Post => A'Length = B'Length and then (for all J in 1 .. A'Length =>
         A (A'First + (J - 1)) = B (B'First + (J - 1))),
       Subprogram_Variant => (Decreases => A'Length);

   function Frame_Sizes (H, Combined : Bytes) return Boolean is
     (H'Length <= Header_Buffer'Length and then
      Combined'Length in Inner_Size .. Max_Text + Inner_Size);

   --  The exact six byte sequences supplied to the streaming HMAC.
   function MAC_Input (H, Combined : Bytes) return Bytes
     with Pre => Frame_Sizes (H, Combined),
       Post => MAC_Input'Result'First = 1 and then
         MAC_Input'Result'Length = 12 + H'Length + Combined'Length and then
         256 * Natural (MAC_Input'Result (3)) + Natural (MAC_Input'Result (4)) = H'Length and then
         MAC_Input'Result (1 .. 4) = BE32 (H'Length) and then
         MAC_Input'Result (5 .. 4 + H'Length) = H and then
         MAC_Input'Result (9 + H'Length .. 8 + H'Length + Combined'Length - Inner_Size) =
           Combined (Combined'First .. Combined'Last - Inner_Size) and then
         MAC_Input'Result (13 + H'Length + Combined'Length - Inner_Size .. MAC_Input'Result'Last) =
           Combined (Combined'Last - Inner_Size + 1 .. Combined'Last);

   procedure Equal_Frames (H1, Body1, H2, Body2 : Bytes)
     with Pre => Frame_Sizes (H1, Body1) and then H1 = H2 and then Body1 = Body2,
       Post => Value (MAC_Input (H1, Body1)) = Value (MAC_Input (H2, Body2));

   procedure Unique_Frame (H1, Body1, H2, Body2 : Bytes)
     with Pre => Frame_Sizes (H1, Body1) and then Frame_Sizes (H2, Body2)
       and then MAC_Input (H1, Body1) = MAC_Input (H2, Body2),
       Post => H1'Length = H2'Length and then Body1'Length = Body2'Length and then
         (for all J in 1 .. H1'Length =>
            H1 (H1'First + (J - 1)) = H2 (H2'First + (J - 1))) and then
         (for all J in 1 .. Body1'Length =>
            Body1 (Body1'First + (J - 1)) = Body2 (Body2'First + (J - 1)));

   procedure Unique_Encoded_Frame (H1, Body1, H2, Body2 : Bytes)
     with Pre => Frame_Sizes (H1, Body1) and then Frame_Sizes (H2, Body2)
       and then Value (MAC_Input (H1, Body1)) = Value (MAC_Input (H2, Body2)),
       Post => H1'Length = H2'Length and then Body1'Length = Body2'Length and then
         (for all J in 1 .. H1'Length =>
            H1 (H1'First + (J - 1)) = H2 (H2'First + (J - 1))) and then
         (for all J in 1 .. Body1'Length =>
            Body1 (Body1'First + (J - 1)) = Body2 (Body2'First + (J - 1)));

   procedure Equal_Values (A, B : Bytes)
     with Pre => A = B, Post => Value (A) = Value (B),
       Subprogram_Variant => (Decreases => A'Length);
end Byte_Strings;
