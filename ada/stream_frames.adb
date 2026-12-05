package body Stream_Frames with SPARK_Mode is
   function Padding_Valid (Payload : Bytes; Start : Natural) return Boolean is
      Valid : Boolean := True;
   begin
      for J in 6 .. Payload'Last loop
         Valid := Valid and ((J < Start) or (Payload (J) = 0));
         pragma Loop_Invariant (Valid = (for all K in Start .. J => Payload (K) = 0));
      end loop;
      return Valid;
   end Padding_Valid;

   procedure Advance (Index : in out Position; Chain_Bytes : out Chain; Wire : Bytes) is
   begin
      Index := Index + 1;
      Chain_Bytes := First_Chain;
      Chain_Bytes (5 .. 8) := BE32 (Index);
      Chain_Bytes (9 .. 40) := Wire (Wire'Last - MAC_Tag'Length + 1 .. Wire'Last);
   end Advance;

   procedure Encode (Data : Bytes; Final : Boolean; Payload : out Bytes) is
   begin
      Payload := (others => 0);
      Payload (1) := Boolean'Pos (Final);
      Payload (2 .. 5) := BE32 (Data'Length);
      Payload (6 .. 5 + Data'Length) := Data;
   end Encode;

   function Inspect (Before : State; Index : Position; Payload : Bytes) return Decision is
   begin
      if not Can_Read (Before, Index) or else not Shape_Valid (Payload)
        or else not Padding_Valid (Payload, 6 + Used (Payload))
      then
         return (Rejected, 0);
      end if;
      return ((if Payload (1) = 1 then Complete else Reading), Used (Payload));
   end Inspect;
end Stream_Frames;
