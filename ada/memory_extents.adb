package body Memory_Extents with SPARK_Mode is
   function Overlap (A, B : Region) return Boolean is
   begin
      if A.Count = 0 or else B.Count = 0 or else A.Base = 0 or else B.Base = 0 then
         return False;
      elsif A.Base <= B.Base then
         return B.Base - A.Base < A.Count;
      else
         return A.Base - B.Base < B.Count;
      end if;
   end Overlap;
end Memory_Extents;
