package body Byte_Strings with SPARK_Mode is
   function Value (B : Bytes) return Big.Big_Integer is
     (if B'Length = 0 then 1 else 256 * Value (B (B'First .. B'Last - 1))
                                + Big.To_Big_Integer (Integer (B (B'Last))));

   procedure Equal_Bytes (A, B : Bytes) is
   begin
      if A'Length /= 0 then
         pragma Assert (B'Length /= 0);
         declare
            AP : Bytes renames A (A'First .. A'Last - 1);
            BP : Bytes renames B (B'First .. B'Last - 1);
         begin
            pragma Assert (Value (A) mod 256 = Big.To_Big_Integer (Integer (A (A'Last))));
            pragma Assert (Value (B) mod 256 = Big.To_Big_Integer (Integer (B (B'Last))));
            pragma Assert (A (A'Last) = B (B'Last));
            pragma Assert (Value (AP) = Value (BP));
            Equal_Bytes (AP, BP);
         end;
      end if;
   end Equal_Bytes;

   function MAC_Input (H, Combined : Bytes) return Bytes is
     (BE32 (H'Length) & H & BE32 (Combined'Length - Inner_Size)
      & Combined (Combined'First .. Combined'Last - Inner_Size)
      & BE32 (Inner_Size) & Combined (Combined'Last - Inner_Size + 1 .. Combined'Last));

   procedure Equal_Frames (H1, Body1, H2, Body2 : Bytes) is
      F1 : constant Bytes := MAC_Input (H1, Body1);
      F2 : constant Bytes := MAC_Input (H2, Body2);
   begin
      pragma Assert (Body1 (Body1'First .. Body1'Last - Inner_Size) =
                     Body2 (Body2'First .. Body2'Last - Inner_Size));
      pragma Assert (Body1 (Body1'Last - Inner_Size + 1 .. Body1'Last) =
                     Body2 (Body2'Last - Inner_Size + 1 .. Body2'Last));
      pragma Assert (F1 = F2);
      Equal_Values (F1, F2);
   end Equal_Frames;

   procedure Unique_Frame (H1, Body1, H2, Body2 : Bytes) is
      F1 : constant Bytes := MAC_Input (H1, Body1);
      F2 : constant Bytes := MAC_Input (H2, Body2);
   begin
      pragma Assert (F1 = F2);
      pragma Assert (F1 (3) = F2 (3) and then F1 (4) = F2 (4));
      pragma Assert (H1'Length = H2'Length and then Body1'Length = Body2'Length);
      --  SMT array equality also tracks each slice's lower bound. Recover
      --  the corresponding byte on both sides before applying extensionality.
      for I in 1 .. H1'Length loop
         pragma Assert (H1 (H1'First + (I - 1)) = F1 (4 + I));
         pragma Assert (H2 (H2'First + (I - 1)) = F2 (4 + I));
         pragma Loop_Invariant (for all J in 1 .. I =>
           H1 (H1'First + (J - 1)) = H2 (H2'First + (J - 1)));
      end loop;
      for I in 1 .. Body1'Length loop
         declare
            P : constant Positive := 8 + H1'Length + I +
              (if I <= Body1'Length - Inner_Size then 0 else 4);
         begin
            pragma Assert (Body1 (Body1'First + (I - 1)) = F1 (P));
            pragma Assert (Body2 (Body2'First + (I - 1)) = F2 (P));
         end;
         pragma Loop_Invariant (for all J in 1 .. I =>
           Body1 (Body1'First + (J - 1)) = Body2 (Body2'First + (J - 1)));
      end loop;
   end Unique_Frame;

   procedure Unique_Encoded_Frame (H1, Body1, H2, Body2 : Bytes) is
      F1 : constant Bytes := MAC_Input (H1, Body1);
      F2 : constant Bytes := MAC_Input (H2, Body2);
   begin
      Equal_Bytes (F1, F2);
      pragma Assert (F1 = F2);
      Unique_Frame (H1, Body1, H2, Body2);
   end Unique_Encoded_Frame;

   procedure Equal_Values (A, B : Bytes) is
   begin
      if A'Length /= 0 then
         Equal_Values (A (A'First .. A'Last - 1), B (B'First .. B'Last - 1));
      end if;
   end Equal_Values;
end Byte_Strings;
