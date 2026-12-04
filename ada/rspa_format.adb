package body RSPA_Format with SPARK_Mode is
   function Fields (Size : Record_Size) return Layout is
     (Count       => Size - Overhead,
      Inner_First => Size - MAC_Tag'Length - Inner_Size + 1,
      Outer_First => Size - MAC_Tag'Length + 1);

   function Header (IV : Nonce; AAD : Bytes) return Header_Buffer is
      H : Header_Buffer := (others => 0);
   begin
      H (1 .. 4)   := BE32 (1);
      H (5)        := Version;
      H (6 .. 9)   := BE32 (Nonce'Length);
      H (10 .. 33) := IV;
      H (34 .. 37) := BE32 (AAD'Length);
      if AAD'Length > 0 then
         H (38 .. Header_Base + AAD'Length) := AAD;
      end if;
      return H;
   end Header;

end RSPA_Format;
